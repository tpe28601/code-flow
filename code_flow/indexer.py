"""Build flow.db for one platform.

Stages: modules -> symbols -> calls + EDK2 rules -> protocol member resolution -> dispatch -> finalize.
Only files of the build set are parsed. Other copies of a module are only counted.
"""

from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import re
import time

from code_flow import cscan, db, edkparse, platforms, sources
from code_flow.paths import ROOT, IndexLock, ToolError, read_json, read_text, replace_file

C_EXT = (".c", ".cpp")
ASM_EXT = (".nasm", ".asm", ".s")
H_EXT = (".h",)
CPP_EXT = (".cpp", ".cc", ".cxx")
GUID_RE = re.compile(r"\b(g\w+Guid)\b")
IDENT_RE = re.compile(r"[A-Za-z_]\w*")
NOT_FUNC = {"NULL", "TRUE", "FALSE", "VOID", "EFIAPI", "CONST", "STATIC", "IN", "OUT", "OPTIONAL"}


def guid_key(name):
    """`gEfiDiskInfoScsiInterfaceGuid` and `EFI_DISK_INFO_SCSI_INTERFACE_GUID` -> `diskinfoscsiinterface`."""
    name = name or ""
    if len(name) > 1 and name[0] == "g" and name[1].isupper():
        name = name[1:]
    k = name.replace("_", "").lower()
    return re.sub(r"guid$", "", re.sub(r"^efi", "", k))


def last_ident(text):
    found = [t for t in IDENT_RE.findall(text or "") if t not in NOT_FUNC and not t.isupper()]
    return found[-1] if found else ""


def toolchain_families(platform):
    """INF `[Sources]` entries tagged `| MSFT` / `| GCC` are built only by that family. The tag comes from
    the build folder (`RELEASE_CLANGPDB`), or `toolchainFamily` in platform.json. Clang builds use the GCC
    sources. Unknown toolchain: keep every variant."""
    explicit = platform.get("toolchainFamily")
    if explicit:
        return {f.strip().upper() for f in (explicit if isinstance(explicit, list) else str(explicit).split(","))}
    tag = Path(platform.get("buildDir") or "").name.upper().split("_", 1)[-1]
    if not tag:
        return set()
    if tag.startswith(("VS", "MSVC")):
        return {"MSFT", tag}
    if tag.startswith(("GCC", "CLANG", "XCODE", "LLVM")):
        return {"GCC", tag}
    return set()


CPU_MACROS = {"X64": "MDE_CPU_X64", "IA32": "MDE_CPU_IA32", "AARCH64": "MDE_CPU_AARCH64", "ARM": "MDE_CPU_ARM",
              "RISCV64": "MDE_CPU_RISCV64", "LOONGARCH64": "MDE_CPU_LOONGARCH64", "EBC": "MDE_CPU_EBC"}
PCD_GETTER = re.compile(r"(?:Fixed|Feature|Patch)?PcdGet(?:Bool|8|16|32|64)?")
PCD_VALUE = re.compile(r"^\s*#\s*define\s+_PCD_VALUE_(\w+)\s+(.+?)\s*$", re.M)


def autogen_pcds(build_dir):
    """FixedAtBuild PCD values the build used for this module (its AutoGen.h), for `#if FixedPcdGet*`."""
    out = {}
    if not build_dir:
        return out
    for path in (Path(build_dir) / "DEBUG" / "AutoGen.h", Path(build_dir) / "AutoGen.h"):
        try:
            text = read_text(path)
        except OSError:
            continue
        for name, value in PCD_VALUE.findall(text):
            value = re.sub(r"\(\s*\w+\s*\)", " ", value).strip(" ()")
            value = re.sub(r"(?<=\d)[uUlL]+\b", "", value).strip()
            if value.upper() in ("TRUE", "FALSE"):
                out[name] = int(value.upper() == "TRUE")
            elif re.fullmatch(r"0[xX][0-9A-Fa-f]+|\d+", value):
                out[name] = int(value, 0) if not re.fullmatch(r"0\d+", value) else int(value)
        break
    return out


def pcd_number(value):
    value = re.sub(r"\(\s*\w+\s*\)", " ", value).strip(" ()")
    value = re.sub(r"(?<=\d)[uUlL]+\b", "", value).strip()
    if value.upper() in ("TRUE", "FALSE"):
        return int(value.upper() == "TRUE")
    if re.fullmatch(r"0[xX][0-9A-Fa-f]+|\d+", value):
        return int(value, 16) if value[:2].lower() == "0x" else int(value)
    return None


def known_macros(rec):
    """What the preprocessor knows for this module: its CPU arch and its FixedAtBuild PCD values."""
    arch = (rec.get("arch") or "").upper()
    if arch not in CPU_MACROS:
        return None
    return {CPU_MACROS[arch]: 1, "undefined": {m for a, m in CPU_MACROS.items() if a != arch},
            "pcd": autogen_pcds(rec.get("buildDir"))}


DEFINE_LINE = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)(\()?[ \t]*(.*?)\s*$")
INCLUDE_LINE = re.compile(r"^\s*#\s*include\s*([<\"])([^>\"]+)[>\"]")
# Host-OS macros a firmware compiler never defines (POSIX / Apple / BSD branches of portable libraries).
OS_ABSENT = {"__unix__", "__unix", "unix", "__linux__", "__linux", "linux", "__APPLE__", "__MACH__", "__HAIKU__",
             "__midipix__", "__FreeBSD__", "__NetBSD__", "__OpenBSD__", "__DragonFly__", "__CYGWIN__", "__ANDROID__",
             "__sun", "_AIX", "__QNX__", "__EMSCRIPTEN__", "__wasi__", "_POSIX_VERSION", "__GLIBC__"}
STD_HEADERS = {"stdio.h", "stdlib.h", "string.h", "stdint.h", "stddef.h", "stdarg.h", "stdbool.h", "limits.h",
               "ctype.h", "time.h", "errno.h", "assert.h", "math.h", "wchar.h", "inttypes.h", "signal.h",
               "setjmp.h", "locale.h", "float.h", "intrin.h", "unistd.h", "fcntl.h", "strings.h"}
COMMENTED_DEFINE = re.compile(r"^\s*(?://+|/\*+)\s*#\s*define\s+([A-Za-z_]\w*)\b")
UNDEF_LINE = re.compile(r"^\s*#\s*undef\s+([A-Za-z_]\w*)")
COND_LINE = re.compile(r"^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b\s*(\w*)")
FLAG_DEFINE = re.compile(r"(?:^|\s)[-/]D\s*([A-Za-z_]\w*)(?:=(\S+))?")


def define_value(text):
    """`0`, `(1U)`, `TRUE` -> int; empty -> 1; anything else -> None (defined, value unknown)."""
    text = re.sub(r"/\*.*?\*/|//.*$", "", text).strip()
    if not text:
        return 1
    text = re.sub(r"(?<=[0-9A-Fa-f])[uUlL]+\b", "", text).strip()
    while text.startswith("(") and text.endswith(")"):
        text = text[1:-1].strip()
    if text.upper() in ("TRUE", "FALSE"):
        return int(text.upper() == "TRUE")
    if re.fullmatch(r"0[xX][0-9A-Fa-f]+|\d+", text):
        return int(text, 16) if text[:2].lower() == "0x" else int(text)
    return None


def chain_value(conds, known):
    """Is code under these #if chains compiled? Each chain lists the conditions of its #if / #elif so far
    (None for #else); the last one is the branch the code is in. True / False / None (unknown)."""
    for chain in conds:
        for k, expr in enumerate(chain):
            last = k == len(chain) - 1
            value = True if expr is None else cscan.evaluate(expr, known)
            if value is None:
                return None
            if last and not value:
                return False
            if not last and value:
                return False     # an earlier branch of this chain was taken
    return True


def scan_defines(text, facts, header=True, includes=None):
    """Collect `#define` facts of one file into `facts`: name -> {"values": set, "poison": bool,
    "commented": bool}. Only unconditional defines count (plus `#ifndef M  #define M 0` defaults);
    a define under any other condition, an `#undef` or an include guard makes the name unknown. A define
    in a .c file only applies to that file, so for everyone else the name is unknown too."""
    stack, first = [], None
    chains = []   # per level: the conditions of this #if chain so far; the last one is the current branch
    text = re.sub(r"\\[ \t]*\r?\n", " ", text)   # `#if A || \` + next line: one logical line
    for line in text.splitlines():
        if "#" not in line:
            continue
        c = COND_LINE.match(line)
        if c:
            kind, word = c[1], c[2]
            rest = re.sub(r"//.*$|/\*.*$", "", line[c.end(1):]).strip()
            if first is None:
                first = (kind, word)
            if kind in ("if", "ifdef", "ifndef"):
                stack.append((kind, word))
                chains.append([rest if kind == "if" else f"defined({word})" if kind == "ifdef" else f"!defined({word})"])
            elif kind == "endif" and stack:
                stack.pop()
                chains.pop()
            elif kind in ("else", "elif") and stack:
                stack[-1] = ("else", "")
                chains[-1].append(rest if kind == "elif" else None)
            continue
        if includes is not None:
            inc = INCLUDE_LINE.match(line)
            if inc:
                guard = [s for s in stack if s != first or s[0] != "ifndef"]
                conds = [list(ch) for s, ch in zip(stack, chains) if s != first or s[0] != "ifndef"]
                includes.append((inc[2].strip().replace("\\", "/"), inc[1] == '"', bool(guard), conds))
                continue
            computed = re.match(r"\s*#\s*include\s+([A-Za-z_]\w*)", line)
            if computed or re.match(r"\s*#\s*include\b", line):
                # `#include MBEDTLS_CONFIG_FILE`: followed when the macro's text is known
                guard = [s for s in stack if s != first or s[0] != "ifndef"]
                conds = [list(ch) for s, ch in zip(stack, chains) if s != first or s[0] != "ifndef"]
                includes.append((("macro", computed[1]) if computed else None, False, bool(guard), conds))
                continue
        m = DEFINE_LINE.match(line)
        if m:
            # `#define F(x) ...`: defined, no numeric value
            name, value, fnlike = m[1], (None if m[2] else define_value(m[3])), bool(m[2])
            m = (m[0], m[1], m[3])
            fact = facts.setdefault(name, {"values": set(), "poison": False, "commented": False})
            if value is None and not fnlike and m[2].strip():
                fact["raw"] = m[2].strip()
            outer = [s for s in stack if s != first or s[0] != "ifndef"]   # the include guard does not count
            if not header:
                fact["poison"] = fact["hard"] = True
            elif stack and stack[-1] == ("ifndef", name) and not m[2].strip():
                fact["poison"] = fact["hard"] = True   # an include guard (`#ifndef X_H / #define X_H`)
            elif outer == [("ifndef", name)]:
                fact["values"].add(value)          # `#ifndef M / #define M 0`: a default
            elif outer:
                fact["poison"] = True              # defined only under some other condition:
                # keep those conditions, a TU can still decide them (`#if defined(A_C)  #define CAN_A`, #68)
                fact.setdefault("conds", []).append(
                    ([list(ch) for s, ch in zip(stack, chains) if s != first or s[0] != "ifndef"], value))
            else:
                fact["values"].add(value)
            continue
        m = COMMENTED_DEFINE.match(line)
        if m:
            facts.setdefault(m[1], {"values": set(), "poison": False, "commented": False})["commented"] = True
            continue
        m = UNDEF_LINE.match(line)
        if m:
            # Kept with its conditions (#73): an `#undef` in a dead branch does nothing, and one of a name
            # that is never defined does nothing either. The lookup decides.
            fact = facts.setdefault(m[1], {"values": set(), "poison": False, "commented": False})
            fact.setdefault("undefs", []).append(
                [list(ch) for s, ch in zip(stack, chains) if s != first or s[0] != "ifndef"])


def guid_kind(name, decinfo):
    if name in decinfo:
        return decinfo[name]["kind"]
    if name.endswith("ProtocolGuid"):
        return "protocol"
    if name.endswith("PpiGuid"):
        return "ppi"
    return "guid"


def finish(out, wait=30.0, keep=2, tmp=None):
    """Publish a finished build (`flow*.db.tmp`): rename it to a new `flow-<stamp>.db`, point `current.txt`
    at it, then remove older databases that nobody holds open any more, keeping the newest `keep` (the new
    one included) so the previous index stays around for before/after comparisons. Nothing here replaces an
    open file. Without `tmp` (`index --finish`), the newest finished build in the folder is used."""
    folder = Path(out).parent
    if tmp is None:
        built = sorted(folder.glob("flow*.db.tmp"), key=lambda p: p.stat().st_mtime)
        tmp = built[-1] if built else folder / "flow.db.tmp"
    tmp = Path(tmp)
    if not tmp.is_file():
        raise ToolError("NOTHING_TO_FINISH", "沒有已完成但尚未換上的索引（flow*.db.tmp）。", 1)
    new = folder / f"flow-{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 1000000:06d}.db"
    os.replace(tmp, new)
    pointer = folder / "current.txt.tmp"
    pointer.write_text(new.name, encoding="utf-8")
    try:
        replace_file(pointer, folder / "current.txt", wait)
    except PermissionError as exc:
        raise ToolError("DB_LOCKED", "索引已建好，但 current.txt 被占用，換不上去。稍後再執行 index --finish。",
                        1, db=str(new)) from exc
    removed = []
    keep = max(1, int(keep or 1))
    older = sorted((p for p in folder.glob("flow-*.db") if p != new), key=lambda p: p.name, reverse=True)
    kept = older[:keep - 1]
    for old in folder.glob("flow*.db"):
        if old != new and old not in kept:
            try:
                old.unlink()
                removed.append(old.name)
            except OSError:
                pass  # still open somewhere (Windows); the next run tries again
    return {"finished": new.name, "removed": removed, "kept": [p.name for p in kept]}


def load_rules(base, out):
    """Repo rules + local rule files that never go into the repo (company APIs):
    `<data>/rules/*.json` for every platform, then `<data>/platforms/<name>/rules.json`.
    Later files add calls (same name = replaced), service roots and event types."""
    rules = read_json(base)
    platform_dir = Path(out).parent
    local = sorted((platform_dir.parent.parent / "rules").glob("*.json")) + [platform_dir / "rules.json"]
    used = [Path(base).name]
    for path in local:
        extra = read_json(path)
        if extra is None:
            continue
        if not isinstance(extra, dict) or not isinstance(extra.get("calls", []), list):
            raise ToolError("INVALID_RULES", f"規則檔格式不對：{path}")
        by_name = {r["name"]: r for r in rules["calls"]}
        for rule in extra.get("calls", []):
            if not isinstance(rule, dict) or not rule.get("name") or not rule.get("edge"):
                raise ToolError("INVALID_RULES", f"規則要有 name 和 edge：{path}")
            by_name[rule["name"]] = rule
        rules["calls"] = list(by_name.values())
        rules["serviceRoots"] = sorted(set(rules.get("serviceRoots", [])) | set(extra.get("serviceRoots", [])))
        rules.setdefault("eventTypes", {}).update(extra.get("eventTypes", {}))
        used.append(str(path))
    return rules, used


NUM_RE = re.compile(r"\b(?:0[xX][0-9A-Fa-f]+|\d+)[uUlL]*\b")


def number(text):
    """`0x0A51`, `2641`, `0x00000A51u` -> 2641; anything else -> None."""
    text = (text or "").strip().rstrip("uUlL")
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None


RECEIVER_IDENT = re.compile(r"[A-Za-z_]\w*")
DESIGNATED = re.compile(r"^\.\s*(\w+)\s*=\s*(.*)$", re.S)
CAST_PREFIX = re.compile(r"^\s*(?:\(\s*[A-Za-z_][\w\s\*]*\)\s*)*")
# A sub-object handed out of a function: `return &Dev->PciIo;`, `*PciIo = &Dev->PciIo;`,
# `Desc->Ppi = &Dev->Ppi;`. The root (`Dev`) is then an object others use through that interface.
# An argument that is itself an object source: `Obj->Reader (Obj)`, `PkgReaderCtor (...)`, `&Ctx->Reader`.
ARG_SOURCE = re.compile(r"^\s*(?:\(\s*[A-Za-z_][\w\s\*]*\)\s*)*(?:&\s*[A-Za-z_]\w*\s*(?:->|\.)|"
                        r"[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*\s*\()")
# The console splitter publishes the aggregate console on a virtual handle and stores it in the system table.
SLOT = re.compile(r"^([A-Za-z_]\w*)\[([^\[\]]+)\]$")
SLOT_RECEIVER = re.compile(r"^([A-Za-z_]\w*)\[([^\[\]]+)\](?:->|\.)([A-Za-z_]\w*)$")
CONSOLE_FIELDS = ("ConIn", "ConOut", "StdErr")
CONSOLE_HANDLES = ("ConsoleInHandle", "ConsoleOutHandle", "StandardErrorHandle")
CONSOLE_SET = re.compile(r"\b(?:gST|SystemTable|mST|gSystemTable)\s*->\s*(?:ConIn|ConOut|StdErr|ConsoleInHandle|"
                         r"ConsoleOutHandle|StandardErrorHandle)\s*=(?!=)")
# Interfaces the console splitter publishes on its virtual console handles.
CONSOLE_GUID = re.compile(r"SimpleText(?:In(?:put)?(?:Ex)?|Out(?:put)?)|SIMPLE_TEXT_(?:INPUT|OUTPUT)|SimplePointer|"
                          r"AbsolutePointer|SIMPLE_POINTER|ABSOLUTE_POINTER", re.I)
PLAIN_REF = re.compile(r"&?[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)*")
CONSOLE_FROM = re.compile(r"^(?:gST|SystemTable|mST|gSystemTable)\s*->\s*(ConIn|ConOut|StdErr)$")
# Edges that make a function reachable from somewhere.
REF_KINDS = {"calls", "calls_via_protocol", "fp_assign", "table_fn", "registers", "entry", "implemented_by", "notify",
             "smi_handler"}
LOCATE_INTO = re.compile(r"\b(?:LocateProtocol|HandleProtocol|OpenProtocol)\s*\(\s*(?:[^,()]+,\s*)?&\s*(g\w+Guid)\b"
                         r"[^;]*?&\s*\(?\s*([A-Za-z_]\w*)\s*\)?\s*\)\s*;", re.S)
HANDOFF_BODY = re.compile(r"(?:\breturn\s+|\*\s*\w+\s*=\s*|(?:->|\.)\s*(?:Ppi|Interface|Protocol)\s*=\s*)"
                          r"(?:\(\s*[A-Za-z_][\w\s\*]*\)\s*)*&\s*\(?\s*([A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)+)")


class Indexer:
    def __init__(self, platform, out_path, progress=None, rules_path=None, keep=None, cancel=None):
        self.keep = keep
        self.cancel = cancel          # threading.Event: set it to stop the run (web 停止, 0.6.0)
        self._ticks = 0
        self.p = platform
        self.repo = Path(platform["repo"])
        self.out = Path(out_path)
        report = progress or (lambda stage, msg: None)

        def progress_and_check(stage, message):
            self.check_cancel()
            report(stage, message)
        self.progress = progress_and_check
        self.rules, self.rule_files = load_rules(rules_path or ROOT / "rules" / "edk2.json", self.out)
        self.rule_by_name = {r["name"]: r for r in self.rules["calls"]}
        self.service_roots = set(self.rules.get("serviceRoots", []))
        self.pcd_read = re.compile(self.rules["pcd"]["read"])
        self.pcd_write = re.compile(self.rules["pcd"]["write"])
        self.limit_names = int(platform["limits"]["max_edges_per_name"])
        self.limit_bytes = int(platform["limits"]["max_db_mb"]) * 1024 * 1024
        self.warnings = []
        self.stats = defaultdict(int)
        self.finder = sources.InfFinder(self.repo, platform.get("packagesPath") or [])
        self._macros = None
        self._project_macros = None
        self._map_symbols = None
        self._rename_undecided = set()
        self._project_seen = set()
        self._headers, self._include_hits, self._missing_headers = {}, {}, Counter()
        self.families = toolchain_families(platform)

    # ---------- helpers ----------
    def rel(self, path):
        try:
            return Path(path).resolve().relative_to(self.repo.resolve()).as_posix()
        except ValueError:
            return Path(path).as_posix()

    def check_cancel(self):
        if self.cancel is not None and self.cancel.is_set():
            raise ToolError("CANCELLED", "已停止建立索引，原本的索引沒有變動。", 1)

    def tick(self):
        self._ticks += 1
        if self._ticks % 2000 == 0:
            self.check_cancel()

    def check_size(self, stage):
        self.check_cancel()
        self.conn.commit()
        size = self.tmp.stat().st_size
        if size > self.limit_bytes:
            raise ToolError("DB_TOO_LARGE", f"資料庫在「{stage}」階段超過上限（{size // 1048576} MB）。",
                            1, stage=stage, top_names=self.top_ambiguous())

    def top_ambiguous(self):
        rows = self.conn.execute(
            "SELECT name, COUNT(*) c FROM unresolved GROUP BY name ORDER BY c DESC LIMIT 20").fetchall()
        return [{"name": n, "count": c} for n, c in rows]

    def source_status(self, path, module, status):
        """Every file an INF lists, with what happened to it, so a file search that finds no symbols can say
        why (0.5.2): scanned (it may still have no functions), missing, type_not_indexed, other_toolchain,
        not_in_image."""
        self.conn.execute("INSERT INTO sources VALUES(?,?,?)", (self.rel(path), module, status))

    def record_dropped(self, rec):
        for src in rec["info"]["sources"]:
            self.source_status(src, rec["info"]["name"], "not_in_image")

    def node(self, nid, kind, name, phase="", module="", file="", line_start=None, line_end=None, attrs=None):
        if nid in self.nodes:
            return nid
        self.tick()
        self.nodes.add(nid)
        self.conn.execute("INSERT INTO nodes VALUES(?,?,?,?,?,?,?,?,?)",
                          (nid, kind, name, phase, module, file, line_start, line_end,
                           json.dumps(attrs, ensure_ascii=False) if attrs else None))
        self.stats[f"node.{kind}"] += 1
        return nid

    def edge(self, src, dst, kind, confidence, file="", line=None, snippet=""):
        key = (src, dst, kind, line)
        if key in self.edge_keys:
            return
        self.edge_keys.add(key)
        self.tick()
        self.edge_pairs.add((src, dst, kind))
        if kind in REF_KINDS:
            refs = self.__dict__.setdefault("in_refs", defaultdict(set))
            refs[dst].add(src)
        self.conn.execute("INSERT INTO edges VALUES(?,?,?,?,?,?,?)",
                          (src, dst, kind, confidence, file, line, snippet))
        self.stats[f"edge.{kind}"] += 1

    def guid_node(self, name):
        info = self.decinfo.get(name, {})
        return self.node(f"guid:{name}", guid_kind(name, self.decinfo), name,
                         attrs={"value": info["value"]} if info else None)

    def snippet(self, file, line):
        lines = self.raw_lines.get(file)
        return cscan.snippet(lines, line) if lines and line else ""

    def unresolved(self, file, line, name, reason):
        self.stats[f"unresolved.{reason}"] += 1
        self.conn.execute("INSERT INTO unresolved VALUES(?,?,?,?)", (file, line, name, reason))

    # ---------- run ----------
    def run(self):
        self.out.parent.mkdir(parents=True, exist_ok=True)
        # One run per platform across processes (web, CLI, a second window): two runs used to share
        # flow.db.tmp and delete each other's file (0.6.0).
        with IndexLock(self.out.parent):
            return self._run()

    def _run(self):
        started = time.monotonic()
        folder = self.out.parent
        for old in folder.glob("flow*.db.tmp"):
            try:
                old.unlink()      # left by a run that was stopped or crashed; nobody else builds now
            except OSError:
                pass
        self.tmp = folder / f"flow-build-{os.getpid()}-{time.time_ns()}.db.tmp"
        self.conn = db.create(self.tmp)
        self.nodes, self.edge_keys, self.edge_pairs = set(), set(), set()
        self.raw_lines = {}
        try:
            self.stage_modules()
            self.check_size("modules")
            self.stage_symbols()
            if self._rename_undecided:
                names = sorted(self._rename_undecided)
                self.warnings.append(f"#define 改名的函式 {len(names)} 個在目前條件下判斷不出用哪個名稱（沒有連結 map 可對照），"
                                     "保留原寫法：" + "、".join(names[:15]) + ("…" if len(names) > 15 else ""))
            self.check_size("symbols")
            self.stage_calls()
            self.check_size("calls")
            self.stage_members()
            self.check_size("protocol members")
            self.stage_dispatch()
            self.prune_dead_registrations()
            if self._missing_headers:
                # Why include closures stay open: the headers most often not found (fix the biggest first).
                self.warnings.append("TU 找不到的標頭（前 15）：" + "、".join(
                    f"{n}×{c}" for n, c in self._missing_headers.most_common(15)))
            meta = {"platform": self.p["name"], "repo": str(self.repo), "createdAt": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "gitHead": platforms.git_head(self.repo), "seconds": round(time.monotonic() - started, 1),
                    "stats": dict(self.stats), "warnings": self.warnings[:200], "rules": self.rule_files}
            for key, value in meta.items():
                self.conn.execute("INSERT INTO meta VALUES(?,?)", (key, json.dumps(value, ensure_ascii=False)))
            self.progress("finalize", "建立索引與全文搜尋")
            db.finalize(self.conn)
            self.check_size("finalize")
            self.conn.close()
        except BaseException:
            self.conn.close()
            self.tmp.unlink(missing_ok=True)
            raise
        finish(self.out, keep=self.keep if self.keep else (self.p.get("limits") or {}).get("keep_dbs", 2), tmp=self.tmp)
        return meta

    def git_head(self):
        return platforms.git_head(self.repo)

    # ---------- stage 1: modules ----------
    def stage_modules(self):
        self.progress("modules", "讀取建置集")
        if self.p.get("buildDir"):
            records = sources.from_build_dir(self.p["buildDir"], self.finder, self.warnings)
        else:
            records = sources.from_inf_list(self.p["infList"], self.finder, self.warnings)
        self.modules = {}
        seen = {}
        for rec in records:
            key = (str(rec["inf"]).lower(), rec["arch"])
            if key in seen:
                continue
            info = edkparse.parse_inf(rec["inf"], rec["arch"] or None, self.families)
            self.stats["sources.other_toolchain"] += len(info["skippedSources"])
            for token in info["skippedSources"]:
                self.source_status(Path(rec["inf"]).parent / token, info["name"], "other_toolchain")
            mid = f"mod:{self.rel(rec['inf'])}@{rec['arch'] or 'ANY'}"
            rec.update(id=mid, info=info)
            seen[key] = rec
            self.modules[mid] = rec
        image_filtered = self.apply_image_report()
        # Library links: Makefile STATIC_LIBRARY_FILES when present, else by library class.
        by_class = defaultdict(list)
        for rec in self.modules.values():
            for cls in rec["info"]["libraryClass"]:
                by_class[(cls, rec["arch"])].append(rec["id"])
        for rec in self.modules.values():
            if rec.get("libs") is not None:
                rec["libIds"] = [seen[(str(l["inf"]).lower(), l["arch"])]["id"] for l in rec["libs"]
                                 if (str(l["inf"]).lower(), l["arch"]) in seen]
            else:
                rec["libIds"] = self.libs_by_class(rec, by_class)
        if image_filtered and any(rec.get("libs") is not None for rec in self.modules.values()):
            # Libraries that only the dropped modules linked are not in the image either (#76).
            linked, todo = set(), [lib for rec in self.modules.values() if not rec["info"]["libraryClass"]
                                   for lib in rec["libIds"]]
            while todo:
                lib = todo.pop()
                if lib not in linked:
                    linked.add(lib)
                    todo.extend(self.modules[lib]["libIds"])
            for mid in [m for m, rec in self.modules.items() if rec["info"]["libraryClass"] and m not in linked]:
                self.record_dropped(self.modules[mid])
                del self.modules[mid]
                self.stats["image.libraries_unused"] += 1
        # A library resolves its own calls against the libraries linked next to it.
        co_linked = defaultdict(set)
        for rec in self.modules.values():
            for lib in rec["libIds"]:
                co_linked[lib].update(rec["libIds"])
        for rec in self.modules.values():
            if rec["info"]["libraryClass"] and not rec["libIds"]:
                rec["libIds"] = sorted(co_linked[rec["id"]] - {rec["id"]})
        # Packages -> DEC (GUID values, include dirs for struct typedefs)
        self.decinfo, self.include_dirs, decs = {}, set(), {}
        for rec in self.modules.values():
            for pkg in rec["info"]["packages"]:
                if pkg not in decs:
                    target = self.dec_path(pkg)
                    path = self.pick_dec(target) if target else None
                    decs[pkg] = edkparse.parse_dec(path) if path else None
                dec = decs[pkg]
                if dec:
                    self.include_dirs.update(dec["includes"])
                    rec.setdefault("incDirs", [Path(rec["inf"]).parent])
                    rec["incDirs"].extend(d for d in dec["includes"] if d not in rec["incDirs"])
                    for name, value in dec["guids"].items():
                        self.decinfo.setdefault(name, value)
        for rec in self.modules.values():
            if rec.get("makeIncTotal"):
                self.stats["macros.make_inc_dirs"] += rec["makeIncTotal"]
                self.stats["macros.make_inc_found"] += len(rec.get("makeInc") or ())
            if rec.get("makeInc") and len(rec["makeInc"]) * 2 >= rec.get("makeIncTotal", 0):
                # The Makefile's INC list is the order the compiler really searched (override folders first).
                rest = [d for d in rec.get("incDirs") or [Path(rec["inf"]).parent] if d not in rec["makeInc"]]
                rec["incDirs"] = list(rec["makeInc"]) + rest
                self.stats["macros.make_inc_modules"] += 1
        total, found = self.stats.get("macros.make_inc_dirs", 0), self.stats.get("macros.make_inc_found", 0)
        if total and found * 2 < total:
            self.warnings.append(f"Makefile INC 只找到 {found}/{total} 個資料夾，include 順序改用 DEC（檢查 repo 路徑或 PACKAGES_PATH）")
        for name in sources.PHASES:
            self.node(f"phase:{name}", "phase", name, phase=name)
        for src, dst in sources.BOOT_PHASE_LINKS:
            self.edge(src, dst, "next", "exact")
        for rec in self.modules.values():
            info = rec["info"]
            is_lib = bool(info["libraryClass"])
            phase = "" if is_lib else sources.phase_of(info["type"], info["name"])
            rec["phase"] = phase
            rec["isLib"] = is_lib
            self.node(rec["id"], "library" if is_lib else "module", info["name"], phase=phase,
                      module=rec["id"], file=self.rel(rec["inf"]), line_start=1,
                      attrs={"type": info["type"], "arch": rec["arch"], "guid": info["guid"],
                             "entry": info["entry"], "depex": info["depex"], "libraryClass": info["libraryClass"],
                             "sources": len(info["sources"]), "libs": len(rec["libIds"]),
                             # What the build writes (BASE_NAME), not the folder / INF name: the linker
                             # lists and .map files name `X.lib` / `X.efi` (#70).
                             "output": f"{info['name']}.lib" if is_lib else f"{info['name']}.efi",
                             "buildFolder": Path(rec.get("buildDir") or "").name})
            for g in info["depexGuids"]:
                self.edge(rec["id"], self.guid_node(g), "depends_on", "exact", self.rel(rec["inf"]))
            inf_name = Path(rec["inf"]).name
            self.conn.execute("INSERT OR REPLACE INTO copies VALUES(?,?,?)",
                              (rec["id"], inf_name, max(0, self.finder.count(inf_name) - 1)))
        prebuilt = defaultdict(int)
        for rec in self.modules.values():
            for lib in rec.get("prebuilt") or ():
                prebuilt[lib] += 1
            # A binary-only library: `[Binaries] LIB|Foo.lib` and nothing to compile.
            info = rec["info"]
            libs = [b.split("|")[1].strip() for b in info.get("binaries", ()) if b.upper().startswith("LIB") and "|" in b]
            code = [s for s in info["sources"] if s.suffix.lower() in C_EXT + ASM_EXT]
            if libs and not code:
                for lib in libs:
                    prebuilt[f"{self.rel(rec['inf'])}: {lib}"] += 1
        if prebuilt:
            self.stats["prebuilt.libs"] = len(prebuilt)
            names = sorted(prebuilt, key=lambda k: -prebuilt[k])
            self.warnings.append(f"有 {len(prebuilt)} 個預編譯 .lib 沒有原始碼、不在索引裡（呼叫它們的流程會在這裡斷掉）："
                                 + "、".join(Path(n).name for n in names[:15]) + ("…" if len(names) > 15 else ""))
            self.prebuilt_libs = names
        self.stats["modules"] = sum(1 for r in self.modules.values() if not r["info"]["libraryClass"])
        self.stats["libraries"] = len(self.modules) - self.stats["modules"]

    def apply_image_report(self):
        """Keep only the modules the flash image really holds (#76). The report also gives each module's FV
        and its place in it, which stage_dispatch uses as the boot order."""
        self.image = None
        path = self.p.get("imageReport") or (sources.find_image_report(self.p["buildDir"]) if self.p.get("buildDir") else None)
        if not path:
            return False
        report = sources.parse_image_report(path)
        if not report:
            self.warnings.append(f"映像內容報告讀不懂，沒有套用：{path}")
            return False
        by_guid, by_name = {}, {}
        for index, (fv, guid, name) in enumerate(report["files"]):
            by_guid.setdefault(guid, (index, fv))
            if name:
                by_name.setdefault(name.lower(), (index, fv))
        # FVs the report lists outside the FD regions (`fvsOutside`) are not dispatched on this platform
        # (decision of 0.4.6): their modules are dropped like any other module missing from the image.
        outside_names = {name.lower() for _, name in report["outside"].values() if name}
        drivers = [rec for rec in self.modules.values() if not rec["info"]["libraryClass"]]
        claimed = {(rec["info"].get("guid") or "").upper() for rec in drivers} & set(by_guid)
        place, skipped = {}, []
        for rec in drivers:
            guid = (rec["info"].get("guid") or "").upper()
            hit = by_guid.get(guid) if guid else None
            if hit is None:
                # No GUID, or one the build rewrote (#78): the name decides, unless that image file is
                # already some other module's by GUID.
                named = by_name.get(rec["info"]["name"].lower())
                owner = next((g for _, g, n in report["files"] if n.lower() == rec["info"]["name"].lower()), None)
                if named is not None and owner not in claimed:
                    hit = named
                    if guid:
                        self.stats["image.guid_mismatch_name_matched"] += 1
            if hit is not None:
                place[rec["id"]] = hit
            elif guid in report["outside"] or rec["info"]["name"].lower() in outside_names:
                skipped.append(rec["info"]["name"])
                self.stats["image.outside_skipped"] += 1
        self.stats["image.files"] = len(report["files"])
        self.stats["image.modules_in_image"] = len(place)
        # What the image holds that no indexed module accounts for (Round-13 #1): nested FV images,
        # extra copies of a file already counted, and prebuilt FFS files without source.
        fv_names = {name for name, _ in report["fvs"]}
        claimed_at = {index for index, _ in place.values()}
        claimed_guids = {report["files"][index][1] for index in claimed_at}
        seen = set()
        for index, (_, guid, name) in enumerate(report["files"]):
            if index in claimed_at:
                seen.add(guid)
                continue
            if name.upper() in fv_names:
                self.stats["image.nested_fvs"] += 1
            elif guid in claimed_guids or guid in seen:
                self.stats["image.duplicate_copies"] += 1
            else:
                self.stats["image.prebuilt_ffs"] += 1
            seen.add(guid)
        if len(place) * 3 < len(drivers):
            self.warnings.append(f"映像內容報告只對到 {len(place)}/{len(drivers)} 個模組，看起來不是這個建置的報告，沒有套用：{path}")
            return False
        dropped = [rec for rec in drivers if rec["id"] not in place]
        for rec in dropped:
            self.record_dropped(rec)
            del self.modules[rec["id"]]
        self.stats["image.modules_not_in_image"] = len(dropped)
        if skipped:
            self.warnings.append(f"其中 {len(skipped)} 個在映像報告的 fvsOutside（FD 範圍外，不會派發）："
                                 + "、".join(sorted(skipped)[:20]) + ("…" if len(skipped) > 20 else ""))
        if dropped:
            names = sorted(rec["info"]["name"] for rec in dropped)
            self.warnings.append(f"有建置但不在映像裡的模組 {len(dropped)} 個，不列入索引："
                                 + "、".join(names[:20]) + ("…" if len(names) > 20 else ""))
        parents = dict(report["fvs"])
        self.image = {"place": place, "parents": parents, "path": str(path)}
        return True

    @property
    def macros(self):
        """$(MACRO) values: environment < DSC (DEFINE / [Defines]) < platform `defines` (like build -D)."""
        if self._macros is None:
            known = {k: v for k, v in os.environ.items() if re.fullmatch(r"\w+", k)}
            known.update({"WORKSPACE": str(self.repo)})
            user = dict(self.p.get("defines") or {})
            dsc = self.p.get("dsc")
            if not dsc and self.p.get("fdf"):
                fdf = Path(self.p["fdf"])
                same = fdf.with_suffix(".dsc")
                found = [same] if same.is_file() else sorted(fdf.parent.glob("*.dsc"))
                dsc = found[0] if len(found) == 1 else None
            merged = {**known, **user}
            if dsc:
                merged = edkparse.parse_dsc_defines(dsc, [self.repo, *self.finder.packages_path], merged)
                merged.update(user)
            self._macros = merged
        return self._macros

    def dec_path(self, pkg):
        """INF [Packages] entry -> DEC to look up; expands $(MACRO), else falls back to the part after it."""
        if "$(" not in pkg:
            return pkg
        value = edkparse.expand(pkg, self.macros).replace("\\", "/")
        if "$(" not in value:
            return value
        tail = value.rsplit(")", 1)[-1].strip("/")
        if tail.lower().endswith(".dec"):
            return tail
        self.warnings.append(f"DEC 路徑的巨集沒有值：{pkg}（請用 platform-add --define NAME=VALUE 或 --dsc 設定）")
        return None

    def pick_dec(self, pkg):
        """Choose the DEC copy this platform uses.

        Trees often carry several edk2 copies (each with its own MdePkg). Order: PACKAGES_PATH
        from the platform record, then the copy whose folder holds the most built INFs.
        """
        hits = self.finder.find(pkg)
        if len(hits) <= 1:
            if not hits:
                self.warnings.append(f"找不到 DEC：{pkg}")
            return hits[0] if hits else None
        built = [str(r["inf"]).lower() for r in self.modules.values()]
        votes = []
        for hit in hits:
            folder = str(hit.parent).lower() + os.sep
            votes.append((sum(1 for inf in built if inf.startswith(folder)), hit))
        votes.sort(key=lambda v: -v[0])
        if votes[0][0] == 0 or (len(votes) > 1 and votes[0][0] == votes[1][0]):
            self.warnings.append(f"DEC 有 {len(hits)} 份、無法判斷用哪一份：{pkg}（請設定 packagesPath）")
            return None
        return votes[0][1]

    def libs_by_class(self, rec, by_class):
        result, todo = [], list(rec["info"]["libraryClasses"])
        seen = set()
        while todo:
            cls = todo.pop()
            if cls in seen:
                continue
            seen.add(cls)
            for lib in by_class.get((cls, rec["arch"]), []) or by_class.get((cls, ""), []):
                if lib not in result and lib != rec["id"]:
                    result.append(lib)
                    todo.extend(self.modules[lib]["info"]["libraryClasses"])
        return result

    # ---------- stage 2: symbols ----------
    def stage_symbols(self):
        self.progress("symbols", "掃描函式、全域變數與結構")
        self.structs, self.aliases, self.member_types = {}, {}, {}
        self.funcs = defaultdict(lambda: defaultdict(list))   # module -> name -> [fn ids]
        self.fn_info = {}                                      # fn id -> dict
        self.globals = defaultdict(dict)                       # module -> name -> global
        self.define_keys = set()
        self.table_index = defaultdict(list)       # table name -> [(table node id, module id or "", file)]
        self.file_vars = {}
        self.file_externs = {}   # file -> names only declared `extern` there (the definition lives elsewhere)
        self.class_bases = {}
        self.class_fields = defaultdict(dict)
        scanned_headers = set()
        total = len(self.modules)
        for n, rec in enumerate(self.modules.values(), 1):
            if n % 200 == 0:
                self.progress("symbols", f"{n}/{total} 個模組")
            for src in rec["info"]["sources"]:
                ext = src.suffix.lower()
                if ext not in C_EXT + H_EXT + ASM_EXT:
                    # .asl / .vfr / .uni / images …: not read by the indexer (Round-13 #3).
                    self.stats[f"scan.file_types.skipped{ext or '.(none)'}"] += 1
                    self.source_status(src, rec["info"]["name"], "type_not_indexed")
                    continue
                self.stats[f"scan.file_types.scanned{ext}"] += 1
                if not src.is_file():
                    found = self.packages_source(rec["inf"], src)
                    same = []
                    if not found:
                        # Some builds copy a file next to the INF before compiling; a single file with
                        # that name elsewhere in the repo is very likely the one that gets copied.
                        same = [p for p in self.finder.same_name(src.name) if p.is_file()]
                        if len(same) == 1:
                            found = same[0].resolve()
                            self.stats["sources.same_name"] += 1
                            if self.stats["sources.same_name"] <= 20:
                                self.warnings.append(f"{Path(rec['inf']).name} 的 {src.name} 不在 INF 旁邊，"
                                                     f"改用 repo 裡唯一的同名檔：{self.rel(found)}")
                    if not found:
                        self.source_status(src, rec["info"]["name"], "missing")
                        self.unresolved(self.rel(src), None, src.name, "missing_source")
                        self.stats["sources.missing"] += 1
                        if self.stats["sources.missing"] <= 20:
                            hint = ""
                            if len(same) > 1:
                                hint = f"；repo 裡有 {len(same)} 個同名檔，例如 {self.rel(same[0])}"
                            self.warnings.append(f"找不到原始檔（{Path(rec['inf']).name}）：{self.rel(src)}{hint}")
                        continue
                    if len(same) != 1:
                        self.stats["sources.packages_path"] += 1
                    src = found
                if ext in H_EXT:
                    scanned_headers.add(src)
                self.source_status(src, rec["info"]["name"], "scanned")
                self.scan_source(rec, src)
        if self.stats["sources.missing"] > 20:
            self.warnings.append(f"另外還有 {self.stats['sources.missing'] - 20} 個原始檔找不到（見 unresolved 的 missing_source）")
        # Struct typedefs from package include dirs (needed for function-pointer tables).
        for inc in sorted(self.include_dirs):
            for root, _, files in os.walk(inc):
                for f in files:
                    path = Path(root, f)
                    if f.lower().endswith(".h") and path not in scanned_headers:
                        scanned_headers.add(path)
                        try:
                            result = cscan.scan(read_text(path))
                        except (OSError, RecursionError):
                            continue
                        self.add_tables(result, self.rel(path), None)
                        self.structs.update({k: v for k, v in result["structs"].items() if k not in self.structs})
                        self.aliases.update({k: v for k, v in result["aliases"].items() if k not in self.aliases})
                        self.member_types.update({k: v for k, v in result.get("memberTypes", {}).items() if k not in self.member_types})
                        for cls, bases in result.get("classes", {}).items():
                            self.class_bases.setdefault(cls, bases)
                        for cls, fields in result.get("classFields", {}).items():
                            for k, v in fields.items():
                                self.class_fields[cls].setdefault(k, v)
        self.stats["headers"] = len(scanned_headers)

    def project_macros(self):
        """Project `#define`s the preprocessor can decide for every module: names defined with one
        consistent value and never conditionally or `#undef`'d, and names that only ever appear as a
        commented-out `//#define`. Anything set by a build flag (`-DNAME`) stays unknown."""
        if self._project_macros is not None:
            return self._project_macros
        facts, flags, seen, dirs = {}, set(), set(), set()
        files = []
        for rec in self.modules.values():
            files.extend(p for p in rec["info"]["sources"] if p.suffix.lower() in C_EXT + H_EXT)
            inf_dir = Path(rec["inf"]).parent
            if inf_dir not in dirs:
                dirs.add(inf_dir)
                try:
                    files.extend(inf_dir.rglob("*.h"))
                except OSError:
                    pass
            if rec.get("makefile"):
                try:
                    text = read_text(rec["makefile"])
                except OSError:
                    text = ""
                rec["flagDefines"] = {}
                for line in text.splitlines():
                    if "-D" in line or "/D" in line:
                        for name, value in FLAG_DEFINE.findall(line):
                            flags.add(name)
                            rec["flagDefines"][name] = define_value(value or "")
                            if value:
                                rec.setdefault("flagRaw", {})[name] = value
        for inc in self.include_dirs:
            try:
                files.extend(Path(inc).rglob("*.h"))
            except OSError:
                pass
        for path in files:
            key = str(path).lower()
            if key in seen:
                continue
            seen.add(key)
            if path.suffix.lower() in H_EXT:
                for name, f in self.header_info(path)[0].items():
                    mine = facts.setdefault(name, {"values": set(), "poison": False, "commented": False})
                    mine["values"] |= f["values"]
                    mine["poison"] = mine["poison"] or f["poison"]
                    if f.get("undefs"):
                        mine.setdefault("undefs", []).extend(f["undefs"])
                    mine["commented"] = mine["commented"] or f["commented"]
                continue
            try:
                scan_defines(read_text(path), facts, header=False)
            except OSError:
                continue
        self._project_seen = set(facts) | flags
        defined, undefined = {}, set()
        for name, f in facts.items():
            if f["poison"] or name in flags or name.startswith("MDE_CPU_") or (f.get("undefs") and f["values"]):
                continue
            if f["values"]:
                if len(f["values"]) == 1:
                    defined[name] = next(iter(f["values"]))
            elif f["commented"]:
                undefined.add(name)
        self.stats["macros.project_defined"] = len(defined)
        self.stats["macros.commented_only"] = len(undefined)
        self._project_macros = (defined, undefined)
        return self._project_macros

    # ----- per translation unit: the headers this .c really includes -----
    def header_info(self, path, text=None):
        key = str(path)
        info = self._headers.get(key)
        if info is None:
            facts, includes = {}, []
            try:
                scan_defines(read_text(path) if text is None else text, facts, header=True, includes=includes)
            except OSError:
                pass
            guard = None
            try:
                head = (read_text(path) if text is None else text)[:4000]
                g = re.search(r"^\s*#\s*ifndef\s+(\w+)\s*$\s*^\s*#\s*define\s+\1\b", head, re.M)
                first = re.search(r"^\s*#\s*(if|ifdef|ifndef)\b", head, re.M)
                if g and first and first.start() == g.start():
                    guard = g[1]
            except OSError:
                pass
            info = self._headers[key] = (facts, includes, guard)
        return info

    def _dir_listing(self, d):
        cache = self.__dict__.setdefault("_listings", {})
        key = str(d)
        if key not in cache:
            try:
                cache[key] = {n.lower() for n in os.listdir(d)}
            except OSError:
                cache[key] = set()
        return cache[key]

    def find_include(self, name, quoted, from_dir, inc_dirs):
        dirs = ([from_dir] if quoted else []) + list(inc_dirs)
        first = name.replace("\\", "/").split("/", 1)[0].lower()
        for d in dirs:
            key = (str(d), name)
            hit = self._include_hits.get(key)
            if hit is None:
                # One directory listing per folder instead of a stat per (folder, header): with ~190 -I folders
                # per module most lookups miss, and a set lookup is far cheaper than a failed stat.
                listing = self._dir_listing(d)
                if first not in (".", "..") and first not in listing:
                    hit = False
                else:
                    candidate = Path(d) / name
                    hit = candidate if candidate.is_file() else False
                self._include_hits[key] = hit
            if hit:
                return hit
        return None

    def tu_closure(self, rec, src, text):
        """Headers reached from `src` (AutoGen.h first, as the build force-includes it), in include order,
        searched like the compiler: the including file's folder for "x.h", then the module folder and the
        [Includes] of its packages in INF / DEC order, so an override header earlier in the path wins.
        Returns ([(path, conditional)], complete, reasons) -- reasons: why it is not complete."""
        inc_dirs = rec.get("incDirs") or [Path(rec["inf"]).parent]
        order, seen, complete, guards = [], {}, True, {}
        reasons = set()
        start = []
        build = rec.get("buildDir")
        if build:
            for auto in (Path(build) / "DEBUG" / "AutoGen.h", Path(build) / "AutoGen.h"):
                if auto.is_file():
                    start.append((auto, False))
                    break
        start.append((src, False))
        todo = list(reversed(start))
        while todo:
            path, cond = todo.pop()
            key = str(path)
            if key in seen:
                if seen[key] and not cond:
                    seen[key] = False
                    order = [(p, False if str(p) == key else c) for p, c in order]
                continue
            facts, includes, guard = self.header_info(path, text if path == src else None)
            if guard and guard in guards and guards[guard] != key:
                continue   # another copy of the same header (same include guard) is already in: this one is empty
            if guard:
                guards[guard] = key
            seen[key] = cond
            order.append((path, cond))
            nxt = []
            for name, quoted, conditional, *more in includes:
                if conditional and more and more[0]:
                    # `#if !defined(CONFIG_FILE)  #include "default_config.h"  #else  #include CONFIG_FILE`:
                    # decide the branch with what the preprocessor has seen so far.
                    taken = self.include_taken(more[0], order, facts, rec, complete)
                    if taken is False:
                        reasons.add("cond_include_skipped")
                        continue
                    if taken is True:
                        conditional = False
                        reasons.add("cond_include_taken")
                if isinstance(name, tuple):
                    raw = (rec.get("flagRaw") or {}).get(name[1])
                    for p, _ in reversed(order):
                        raw = raw or self.header_info(p)[0].get(name[1], {}).get("raw")
                        if raw:
                            break
                    target = re.fullmatch(r'\\?["<]\s*([^">\\]+?)\s*\\?[">]', raw.strip()) if raw else None
                    if not target:
                        if not conditional and not cond:
                            complete = False
                            reasons.add("macro_include")
                        continue
                    name, quoted = target[1].replace("\\", "/"), raw.lstrip("\\").startswith('"')
                if name is None:
                    complete = False
                    reasons.add("macro_include")
                    continue
                hit = self.find_include(name, quoted, Path(path).parent, inc_dirs)
                if hit:
                    nxt.append((hit, cond or conditional))
                elif Path(name).name.lower() not in STD_HEADERS:
                    if conditional or cond:
                        # Missing behind an #if: the build compiled, so that branch is not taken here.
                        reasons.add("cond_missing_ignored")
                        continue
                    complete = False
                    reasons.add("not_found")
                    self._missing_headers[Path(name).name] += 1
            todo.extend(reversed(nxt))
            if len(order) > 3000:
                complete = False
                reasons.add("too_many")
                break
        if Path(src).suffix.lower() in H_EXT:
            complete = False   # a header is not compiled alone: what it sees depends on who includes it
            reasons.add("header_source")
        return order, complete, reasons

    def include_taken(self, conds, order, own, rec, complete):
        """True / False / None: is an #include under these #if chains compiled, given the headers already
        included (`order`), the including file's own defines and the build flags?"""
        flags = rec.get("flagDefines") or {}

        def lookup(name):
            if name in flags:
                return ("value", flags[name]) if flags[name] is not None else ("defined",)
            values, poison, commented, found, undone = set(), False, False, False, False
            for facts, c in [(self.header_info(p)[0], c) for p, c in order] + [(own, False)]:
                f = facts.get(name)
                if not f:
                    continue
                found = True
                poison = poison or f["poison"] or (c and bool(f["values"]))
                commented = commented or f["commented"]
                values |= f["values"]
                undone = undone or bool(f.get("undefs"))
            poison = poison or (undone and bool(values))   # defined, and maybe #undef'd again
            if found and not poison and len(values) == 1:
                v = next(iter(values))
                return ("value", v) if v is not None else ("defined",)
            if found and not values and commented and not poison:
                return ("undefined",)
            # The preprocessor reads top to bottom: with every include so far found, a name nobody has
            # defined yet (and no -D for this module) is undefined at this point.
            if not found and (name in OS_ABSENT or (complete and rec.get("makefile") and not name.startswith("_"))):
                return ("undefined",)
            return None
        known = {"undefined": set(), "pcd": {}, "lookup": lookup}
        return chain_value(conds, known)

    def tu_known(self, rec, src, text):
        """`known` for one .c file: its include closure decides project macros. Defined there (one value,
        unconditionally) -> that value; only `//#define`'d there -> undefined; seen nowhere in a complete
        closure and not a build flag -> undefined. Otherwise the repo-wide facts, then unknown."""
        base = dict(rec["known"])
        if not hasattr(self, "_missing_headers"):
            self._missing_headers = Counter()
        order, complete, reasons = self.tu_closure(rec, src, text)
        for r in reasons:
            self.stats[f"macros.open.{r}"] += 1
        flags = rec.get("flagDefines") or {}
        files = [(self.header_info(p)[0], c) for p, c in order]
        self.project_macros()
        defined, undefined = self.project_macros()
        cache = {}
        depth = [0]

        def alias_value(name):
            """`#define MODE MODE_REMOTE` (and `(MODE_A | MODE_B)`): the value of what it expands to."""
            raw = next((f[name].get("raw") for f, _ in files if f.get(name, {}).get("raw")), None)
            if not raw or not re.fullmatch(r"[\w\s()|&+\-<>~]+", raw):
                return None
            depth[0] += 1
            try:
                out = []
                for tok in re.findall(r"[A-Za-z_]\w*|0[xX][0-9A-Fa-f]+|\d+[uUlL]*|<<|>>|[()|&+\-~]", raw):
                    if re.match(r"[A-Za-z_]", tok):
                        a = lookup(tok)
                        if not a or a[0] != "value":
                            return None
                        out.append(str(int(a[1])))
                    elif tok[0].isdigit():
                        t = re.sub(r"[uUlL]+$", "", tok)
                        out.append(str(int(t, 16) if t[:2].lower() == "0x" else int(t)))
                    else:
                        out.append(tok)
                return int(cscan.safe_eval(" ".join(out)))
            except Exception:
                return None
            finally:
                depth[0] -= 1

        def lookup(name):
            if name in cache:
                return cache[name]
            cache[name] = None    # a macro whose condition names itself stays unknown
            values, poison, commented, found = set(), False, False, False
            hard, conds, undefs = False, [], []
            for facts, cond in files:
                f = facts.get(name)
                if not f:
                    continue
                found = True
                undefs.extend(f.get("undefs", ()))
                commented = commented or f["commented"]
                if f["poison"] or (cond and f["values"]):
                    poison = True
                    hard = hard or f.get("hard") or bool(cond and f["values"]) or not f.get("conds")
                    conds.extend(f.get("conds", ()))
                values |= f["values"]
            if poison and not hard and conds and name not in flags and depth[0] < 8:
                # Only defined under conditions: decide those conditions here, recursively (#68).
                depth[0] += 1
                try:
                    taken = [(chain_value(c, known), v) for c, v in conds]
                finally:
                    depth[0] -= 1
                if all(t is False for t, _ in taken):
                    poison = False     # no branch that defines it is compiled
                    if not values:
                        cache[name] = ("undefined",)
                        return cache[name]
                elif all(t is not None for t, _ in taken):
                    poison = False
                    values |= {v for t, v in taken if t}
            if name in flags:
                answer = ("value", flags[name]) if flags[name] is not None else ("defined",)
            elif poison or len(values) > 1:
                answer = None
            elif values:
                v = next(iter(values))
                if v is None and depth[0] < 8:
                    v = alias_value(name)
                answer = ("value", v) if v is not None else ("defined",)
            elif commented:
                answer = ("undefined",)
            elif complete and not found and rec.get("makefile") and not name.startswith("_"):
                answer = ("undefined",)
            elif name in defined:
                v = defined[name]
                answer = ("value", v) if v is not None else ("defined",)
            elif name in undefined or (not found and name in OS_ABSENT and name not in flags):
                answer = ("undefined",)
            elif not found and rec.get("makefile") and not name.startswith("_") and name not in getattr(self, "_project_seen", ()):
                answer = ("undefined",)   # no #define anywhere in the repo's build set, no -D: always 0
            else:
                answer = None
            if undefs and answer is not None and answer != ("undefined",):
                # It is defined somewhere: an `#undef` that may be compiled makes it unknown.
                if depth[0] >= 8:
                    answer = None
                else:
                    depth[0] += 1
                    try:
                        if not all(chain_value(c, known) is False for c in undefs):
                            answer = None
                    finally:
                        depth[0] -= 1
            cache[name] = answer
            return answer

        # Repo-wide facts are only a fallback now: drop them from the plain dict so the closure decides.
        known = {k: v for k, v in base.items() if k in ("pcd", "undefined") or k.startswith("MDE_CPU_")}
        known["undefined"] = {n for n in base["undefined"] if n.startswith("MDE_CPU_")}
        known["lookup"] = lookup

        def raw(name):
            a = lookup(name)
            if not a or a[0] != "defined":
                return None
            return next((f[name].get("raw") for f, _ in files if f.get(name, {}).get("raw")), None)
        known["raw"] = raw
        if "header_source" in reasons:
            self.stats["macros.tu_header"] += 1    # a .h in [Sources]: never closed, counted apart from .c TUs
        else:
            self.stats["macros.tu_complete" if complete else "macros.tu_open"] += 1
        return known

    def index_pcd_values(self, rec):
        """The module's AutoGen.h `_PCD_VALUE_PcdX` lines go into the defines table too, so the value the
        build used (and that `#if FixedPcdGet*` was decided with) can be looked up (#71)."""
        build = rec.get("buildDir")
        if not build or not hasattr(self, "conn"):
            return
        for path in (Path(build) / "DEBUG" / "AutoGen.h", Path(build) / "AutoGen.h"):
            try:
                lines = read_text(path).splitlines()
            except OSError:
                continue
            file = self.rel(path)
            for k, line in enumerate(lines, 1):
                m = PCD_VALUE.match(line)
                if not m or (file, k) in self.define_keys:
                    continue
                self.define_keys.add((file, k))
                value = m[2].strip()
                self.conn.execute("INSERT INTO defines VALUES(?,?,?,?,?)",
                                  (f"_PCD_VALUE_{m[1]}", value, db.sql_int(pcd_number(value)), file, k))
                self.stats["defines.pcd_values"] += 1
            break

    def module_known(self, rec):
        known = known_macros(rec)
        if known is None:
            return None
        defined, undefined = self.project_macros()
        for name, value in defined.items():
            if value is None:
                known.setdefault("defined", set()).add(name)
            else:
                known.setdefault(name, value)
        known["undefined"] = set(known["undefined"]) | undefined
        for name, value in (rec.get("flagDefines") or {}).items():
            known["undefined"].discard(name)
            if value is None:
                known.setdefault("defined", set()).add(name)
            else:
                known[name] = value
        return known

    def packages_source(self, inf, src):
        """INF [Sources] are relative to the INF, but with PACKAGES_PATH the build looks for the same
        relative path under every package root (vendors override a file by placing it in another root)."""
        roots = [self.repo, *self.finder.packages_path]
        inf, src = Path(inf), Path(src)
        for root in sorted(roots, key=lambda r: -len(str(r))):
            try:
                rel = src.resolve().relative_to(Path(root).resolve())
            except ValueError:
                continue
            for other in roots:
                candidate = Path(other) / rel
                if candidate.is_file():
                    return candidate.resolve()
            break
        return None

    def scan_source(self, rec, src):
        file = self.rel(src)
        try:
            text = read_text(src)
            if "known" not in rec:
                rec["known"] = self.module_known(rec)
                self.index_pcd_values(rec)
            if src.suffix.lower() in ASM_EXT:
                result = cscan.scan_asm(text)
            else:
                result = cscan.scan(text, self.tu_known(rec, src, text) if rec["known"] else None)
        except (OSError, RecursionError) as exc:
            self.unresolved(file, None, src.name, f"scan_error:{type(exc).__name__}")
            return
        self.raw_lines[file] = text.splitlines()
        if result.get("pruneFallback"):
            self.stats["scan.prune_fallback"] += 1
        if result.get("pruneRestored"):
            self.stats["scan.prune_restored"] += 1
        if result.get("deadGuards"):
            self.stats["scan.dead_after_guard"] += result["deadGuards"]
        if result.get("debugCodeDropped"):
            self.stats["scan.debug_code_dropped"] += 1
        self.structs.update({k: v for k, v in result["structs"].items() if k not in self.structs})
        self.aliases.update({k: v for k, v in result["aliases"].items() if k not in self.aliases})
        self.member_types.update({k: v for k, v in result.get("memberTypes", {}).items() if k not in self.member_types})
        for g in result["globals"]:
            self.globals[rec["id"]][g["name"]] = {**g, "file": file}
        self.file_vars[file] = {**result.get("fileVars", {}), **{g["name"]: g["type"] for g in result["globals"]}}
        defined = {g["name"] for g in result["globals"]}
        self.file_externs[file] = set(result.get("externs", ())) - defined
        for cls, bases in result.get("classes", {}).items():
            self.class_bases.setdefault(cls, bases)
        for cls, fields in result.get("classFields", {}).items():
            for k, v in fields.items():
                self.class_fields[cls].setdefault(k, v)
        self.add_tables(result, file, rec)
        renames = dict(result.get("renames") or {})
        cands = result.get("renameCandidates") or {}
        for fn in result["functions"]:
            name = fn["name"]
            if name in cands:
                syms = self.map_symbols()
                if syms:
                    # The build's linker maps say which name the code was linked under (#79, Round-12 A1).
                    linked = [v for v in cands[name] if v in syms]
                    if name in renames and renames[name] not in syms and name in syms:
                        del renames[name]
                        self.stats["functions.macro_rename_rejected_by_map"] += 1
                    elif name not in renames and name not in syms and len(linked) == 1:
                        renames[name] = linked[0]
                        self.stats["functions.macro_renamed_by_map"] += 1
                elif name not in renames:
                    self._rename_undecided.add(name)
            if fn["name"] in renames:
                # `#define proc_c proc` then `int proc_c (...)`: the linked symbol is `proc` (#79).
                fn = {**fn, "name": renames[fn["name"]], "writtenAs": fn["name"]}
                self.stats["functions.macro_renamed"] += 1
            base = f"fn:{rec['id'][4:]}#{fn['name']}"
            fid = base if base not in self.fn_info else f"{base}~{Path(file).stem}"
            self.fn_info[fid] = {**fn, "file": file, "module": rec["id"]}
            self.funcs[rec["id"]][fn["name"]].append(fid)
            if fn.get("writtenAs"):
                self.funcs[rec["id"]][fn["writtenAs"]].append(fid)
            if "::" in fn["name"]:   # C++: `Method(...)` inside the class and `obj->Method` find it too
                self.funcs[rec["id"]][fn["name"].rsplit("::", 1)[-1]].append(fid)
            self.node(fid, "function", fn["name"], phase=rec.get("phase", ""), module=rec["id"],
                      file=file, line_start=fn["line"], line_end=fn["end"],
                      attrs={"language": "asm"} if fn.get("asm") else None)
            if fn.get("asm"):
                self.stats["functions.asm"] += 1
            for line, value in fn["strings"]:
                self.conn.execute("INSERT INTO strings VALUES(?,?,?,?)", (fid, file, line, value[:300]))
        self.stats["files"] += 1

    def add_tables(self, result, file, rec):
        """Data tables (initialised globals) and numeric #defines go into the search index, so a property id,
        a policy entry or a default value can be found by value or by name (`find_entry 0x0A51`)."""
        for line, name, value in result.get("defines", ()):
            if (file, line) in self.define_keys:
                continue
            self.define_keys.add((file, line))
            self.conn.execute("INSERT INTO defines VALUES(?,?,?,?,?)", (name, value, db.sql_int(number(value)), file, line))
            self.stats["defines"] += 1
        for g in result["globals"]:
            if not g.get("rows"):
                continue
            owner = rec["id"][4:] if rec else file
            tid = self.node(f"table:{owner}#{g['name']}", "table", g["name"], phase=rec.get("phase", "") if rec else "",
                            module=rec["id"] if rec else "", file=file, line_start=g["line"], line_end=g.get("end"),
                            attrs={"type": g["type"], "rows": len(g["rows"])})
            if not hasattr(self, "table_index"):
                self.table_index = defaultdict(list)
            self.table_index[g["name"]].append((tid, rec["id"] if rec else "", file, g["rows"]))
            for line, text in g["rows"]:
                nums = [t for t in NUM_RE.findall(text) if t.lower().startswith("0x") or len(t.rstrip("uUlL")) >= 3]
                canon = " ".join(sorted({f"0x{number(t):x}" for t in nums}))
                self.conn.execute("INSERT INTO strings VALUES(?,?,?,?)", (tid, file, line, f"{text}  {canon} " if canon else text))
                self.stats["table.rows"] += 1

    # ---------- stage 3: calls and rules ----------
    def visible(self, fids, file):
        """`STATIC` functions in a .c file have internal linkage: only callers in that same file see them
        (a `STATIC` in a header is compiled into every includer, so it stays visible)."""
        out = []
        for f in fids:
            info = self.fn_info.get(f) or {}
            if info.get("static") and info.get("file") != file and not str(info.get("file", "")).lower().endswith(H_EXT):
                continue
            out.append(f)
        return out

    def certain(self, fids):
        """Same name defined twice, one of them only under an #if we could not decide (`mbedtls_ms_time` in
        platform_util.c vs the platform's _ALT one): keep the unconditional definitions."""
        if len(fids) > 1:
            sure = [f for f in fids if not (self.fn_info.get(f) or {}).get("conditional")]
            if sure and len(sure) < len(fids):
                self.stats["calls.conditional_dropped"] += len(fids) - len(sure)
                return sure
        return fids

    def resolve(self, module_id, name, file=None):
        """Return (fn ids, confidence) for a function name seen in module_id."""
        own = self.funcs[module_id].get(name)
        if own and file and any((self.fn_info.get(f) or {}).get("static") for f in own):
            own = self.visible(own, file)
        if own:
            if len(own) > 1 and file:
                same = [f for f in own if self.fn_info[f]["file"] == file]
                if same:
                    return same, "exact"
            own = self.certain(own)
            return own, "exact" if len(own) == 1 else "guess"
        found = []
        for lib in self.modules[module_id]["libIds"]:
            found.extend(self.funcs[lib].get(name, ()))
        if found and any((self.fn_info.get(f) or {}).get("static") for f in found):
            dropped = len(found)
            found = self.visible(found, file)
            self.stats["calls.static_hidden"] += dropped - len(found)
        if not found:
            return [], ""
        found = self.certain(found)
        return found, "exact" if len(found) == 1 else "guess"

    def stage_calls(self):
        self.progress("calls", "解析直接呼叫與 EDK2 規則")
        self.bindings = defaultdict(lambda: defaultdict(set))   # module -> var -> guids
        self.instances = defaultdict(set)                        # guid -> {(module, var)}
        self.fp_assigns = defaultdict(list)                      # member -> [(module, target, fn id, file, line, owner type)]
        self.pending_members = []
        self.member_assigns = []                                 # (fn id, module, file, target, member, fn)
        self.ptr_origins = defaultdict(set)                      # field -> {(module, type of the object it points to)}
        self.ptr_makers = defaultdict(set)                       # field -> {(module, fn that returned the object)}
        self.slot_origins = defaultdict(lambda: {"types": set(), "guids": set()})   # (array, index, field)
        self.handed_types = set()                                # struct types whose objects get installed / handed out
        self.handed_vars = set()                                 # (module, var) installed / handed out
        self.body_handoffs = []                                  # (fn id, `Dev->PciIo`) returned / stored to *Out
        self.param_args = defaultdict(list)                      # callee name -> [(caller fn id, index, arg text)]
        self.console_setters = defaultdict(int)                  # module -> `gST->ConOut = ...` count
        self.console_vars = defaultdict(set)                     # module -> vars bound on gST->Console*Handle
        self.fold_const_guards()
        self.entry_edges()
        linked = {lib for rec in self.modules.values() for lib in rec["libIds"]}
        for fid, fn in list(self.fn_info.items()):
            module, file = fn["module"], fn["file"]
            names = self.__dict__.setdefault("referenced_names", set())
            if self.modules.get(module, {}).get("isLib") and module not in linked:
                # Code in a library no module links never runs: its references keep nothing alive (#69a).
                names = set()
            names.update(c["name"] for c in fn["calls"])
            names.update(a["value"] for a in fn["assigns"])
            for c in fn["calls"] + fn["memberCalls"]:
                for a in c["args"]:
                    names.update(IDENT_RE.findall(a))
            for call in fn["calls"]:
                for i, a in enumerate(call["args"][:8]):
                    bare = a.strip()
                    if ARG_SOURCE.match(a) or (bare in (fn.get("memberCallAssigns") or {}) or
                                               bare in (fn.get("callAssigns") or {}) or bare in (fn.get("varAssigns") or {})):
                        self.param_args[call["name"]].append((fid, i, a))
                self.apply_rule(fid, module, file, call["name"], call["args"], call["line"], member=False, receiver="")
                self.pcd_rule(fid, file, call)
                if call["name"] in (fn.get("vars") or {}):
                    # `ActionCallback (...)` with ActionCallback a parameter / local function pointer: it shadows
                    # any function of that name, so the target is whatever the caller passed in.
                    self.unresolved(file, call["line"], call["name"], "call_through_variable")
                    continue
                targets, confidence = self.resolve(module, call["name"], file)
                if targets:
                    narrowed = self.scope_methods(fid, call["name"], targets)
                    if len(narrowed) != len(targets):
                        targets, confidence = narrowed, "exact" if len(narrowed) == 1 else confidence
                if not targets:
                    self.stats["calls.external"] += 1
                    continue
                if len(targets) > self.limit_names:
                    self.unresolved(file, call["line"], call["name"], "too_many_candidates")
                    continue
                if call.get("undecided") and confidence == "exact":
                    # Inside an #if we could not evaluate: the call may be compiled out.
                    confidence = "guess"
                    self.stats["calls.undecided_branch"] += 1
                for target in targets:
                    self.edge(fid, target, "calls", confidence, file, call["line"], self.snippet(file, call["line"]))
            for call in fn["memberCalls"]:
                root = call["receiver"].replace(" ", "")
                first = (RECEIVER_IDENT.findall(re.sub(r"\[[^\]]*\]", "", root)) or [""])[0]
                if first and first not in (fn.get("vars") or {}) and self.static_never_set(file, first, module):
                    # `STATIC PROTO *gp = 0;` that nothing in the file ever sets: this call never runs (#58).
                    self.unresolved(file, call["line"], f"{call['receiver']}->{call['member']}", "static_ptr_never_set")
                    continue
                handled = self.apply_rule(fid, module, file, call["member"], call["args"], call["line"],
                                          member=True, receiver=root)
                console = bool(CONSOLE_FROM.match(root))
                if handled or (not console and (root.split("->")[0].split(".")[0] in self.service_roots
                                                or root in self.service_roots)):
                    continue
                self.pending_members.append((fid, module, file, call))
            if fn.get("assigns") or fn.get("calls"):
                body = "\n".join(self.raw_lines.get(file, [])[fn["line"] - 1:fn.get("end") or fn["line"]])
                if "&" in body:
                    for m in HANDOFF_BODY.finditer(body):
                        self.body_handoffs.append((fid, m[1]))
                if "Con" in body or "StandardErrorHandle" in body:
                    hits = len(CONSOLE_SET.findall(body))
                    if hits:
                        self.console_setters[module] += hits
            if getattr(self, "table_index", None):
                self.table_refs(fid, fn, module, file)
            for pa in fn.get("ptrAssigns", ()):
                if pa.get("maker"):
                    for m in self.resolve(module, pa["maker"], file)[0][:3]:
                        self.ptr_makers[pa["member"]].add((module, m))
                    continue
                root = RECEIVER_IDENT.findall(pa["value"])[:1]
                if root and not self.funcs[module].get(root[0]):
                    t = self.chain_type(fn, file, root[0])
                    if t:
                        self.ptr_origins[pa["member"]].add((module, self.struct_key(t)))
                    slot = SLOT.match(pa["target"].replace(" ", ""))
                    if slot:
                        # `mDevices[DEV_BT].Ptr = BtProtocol;`: this array slot holds that object / protocol.
                        o = self.slot_origins[(slot[1], slot[2], pa["member"])]
                        if t:
                            o["types"].add(self.struct_key(t))
                        o["guids"] |= self.bindings[module].get(root[0], set())
            for assign in fn["assigns"]:
                if assign["value"] in (fn.get("vars") or {}):
                    continue   # `X->Callback = Callback;` with Callback a parameter: not a function name
                targets, _ = self.resolve(module, assign["value"], file)
                if len(targets) == 1:
                    self.member_assigns.append((fid, module, file, assign["target"], assign["member"], targets[0]))
                    owner = self.chain_type(fn, file, assign["target"])
                    self.fp_assigns[assign["member"]].append(
                        (module, last_ident(assign["target"]), targets[0], file, assign["line"], owner))
                    self.edge(fid, targets[0], "fp_assign", "rule", file, assign["line"],
                              self.snippet(file, assign["line"]))
        self.global_notify_lists()
        if getattr(self, "table_index", None):
            self.table_entries()

    def table_candidates(self, name, module, file):
        """The data table `name` as seen from `module` / `file`: its own, then its libraries', then a header's."""
        hits = self.table_index.get(name, ())
        for scope in ({module}, set(self.modules[module]["libIds"]) if module in self.modules else set(), {""}):
            found = [h for h in hits if h[1] in scope]
            if len(found) > 1:
                found = [h for h in found if h[2] == file] or found
            if found:
                return found
        return []

    def const_wrappers(self):
        """name -> expression for functions that only `return` a build-time PCD expression
        (`BOOLEAN IsSkuB (VOID) { return FixedPcdGetBool (PcdSkuB); }`)."""
        out = {}
        for fid, fn in self.fn_info.items():
            if fn.get("memberCalls") or fn.get("params") or not fn.get("line") or (fn.get("end") or 0) - fn["line"] > 12:
                continue
            if not fn.get("calls") or any(not PCD_GETTER.fullmatch(c["name"]) for c in fn["calls"]):
                continue
            body = "\n".join(self.raw_lines.get(fn["file"], [])[fn["line"] - 1:fn["end"]])
            body = re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", " ", body, flags=re.S))
            m = re.search(r"\{\s*return\s+([^;{}]+);\s*\}\s*$", body)
            if m and cscan.PCD_CALL.search(m[1]):
                out.setdefault(fn["name"], set()).add((fn["module"], " ".join(m[1].split())))
        return out

    def fold_const_guards(self):
        """`if (IsSkuB ()) return EFI_UNSUPPORTED;` at the top of a body with IsSkuB() only returning a
        FixedPcd the module builds as TRUE: nothing after it runs. Calls, assigns and table uses after that
        line are dropped (the same as an always-true macro guard)."""
        wrappers = self.const_wrappers()
        if not wrappers:
            return
        call = re.compile(r"\b(" + "|".join(map(re.escape, wrappers)) + r")\s*\(\s*(?:VOID\s*)?\)")
        for fid, fn in self.fn_info.items():
            if fn.get("liveTo") or not any(c["name"] in wrappers for c in fn.get("calls") or ()):
                continue
            module = fn["module"]
            rec = self.modules.get(module) or {}
            known = rec.get("known")
            if not known:
                continue
            scope = {module, *rec.get("libIds", ())}

            def expr(m):
                found = {e for mod, e in wrappers[m[1]] if mod in scope}
                return f"({next(iter(found))})" if len(found) == 1 else m[0]
            lines = self.raw_lines.get(fn["file"], [])[fn["line"] - 1:fn.get("end") or fn["line"]]
            body = "\n".join(lines)
            body = re.sub(r"/\*.*?\*/", lambda m: "\n" * m[0].count("\n"), body, flags=re.S)
            body = re.sub(r"//[^\n]*", "", body)
            # Line by line, so the line numbers of the body stay put.
            body = "\n".join(call.sub(expr, l) for l in body.split("\n"))
            start = body.find("{")
            if start < 0:
                continue
            dead = cscan.dead_after_guard(body[start:], start, known)
            if dead is None:
                continue
            cut = fn["line"] + body.count("\n", 0, len(body[:dead].rstrip()))   # the guard's last line
            fn["liveTo"] = cut
            for key in ("calls", "memberCalls", "assigns"):
                fn[key] = [c for c in fn.get(key) or () if c.get("line", 0) <= cut]
            live = "\n".join(lines[:cut - fn["line"] + 1])
            names = set(IDENT_RE.findall(live))
            fn["idents"] = sorted(n for n in fn.get("idents") or () if n in names)
            fn["ptrAssigns"] = [a for a in fn.get("ptrAssigns") or () if a.get("value") in names]
            if any(s[0] > cut for s in fn.get("strings") or ()):
                fn["strings"] = [s for s in fn["strings"] if s[0] <= cut]
                if getattr(self, "conn", None):
                    self.conn.execute("DELETE FROM strings WHERE node=? AND line>?", (fid, cut))
            self.stats["calls.const_guard_pruned"] += 1

    MAP_SYMBOL = re.compile(r"^\s*(?:[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8}|0x[0-9A-Fa-f]+|[0-9A-Fa-f]{8,16})\s+([A-Za-z_][\w@?$]*)", re.M)

    def map_symbols(self):
        """Every symbol name in the build's linker / FV `.map` files (read once, on first need)."""
        if self._map_symbols is None:
            names, total = set(), 0
            build = Path(self.p["buildDir"]) if self.p.get("buildDir") else None
            files = []
            if build and build.is_dir():
                try:
                    files = [f for f in build.rglob("*.map") if f.is_file()]
                except OSError:
                    files = []
            seen = set()
            for f in files:
                try:
                    size = f.stat().st_size
                    if size > 64 << 20 or total > 2 << 30 or (f.name.lower(), size) in seen:
                        continue   # the same map is often copied to both DEBUG/ and OUTPUT/
                    seen.add((f.name.lower(), size))
                    total += size
                    text = f.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for m in self.MAP_SYMBOL.finditer(text):
                    sym = m[1].split("@", 1)[0]
                    names.add(sym)
                    if sym.startswith("_"):
                        names.add(sym[1:])   # IA32 MSVC decorates C names with a leading underscore
            self._map_symbols = names
            self.stats["maps.files"] = len(files)
            self.stats["maps.symbols"] = len(names)
        return self._map_symbols

    def table_refs(self, fid, fn, module, file):
        """`uses_table`: a function that names a data table (`&mPpiList`, `mCmds[i]`, `Loop (mTable)`)."""
        last = fn.get("liveTo") or fn.get("end") or fn["line"]
        body = "\n".join(self.raw_lines.get(file, [])[fn["line"] - 1:last])
        # Names in comments or strings are not uses (`/* the unused bits */`).
        code = re.sub(r"/\*.*?\*/", lambda m: "\n" * m[0].count("\n"), body, flags=re.S)
        code = re.sub(r"//[^\n]*", "", code)
        code = re.sub(r'"(?:\\.|[^"\\\n])*"', '""', code)
        local = set(fn.get("vars") or {})
        # `extern T mTable[];` names the real table, it is not a variable of this file (#64).
        file_level = set(getattr(self, "file_vars", {}).get(file, {})) - getattr(self, "file_externs", {}).get(file, set())
        own_globals = getattr(self, "globals", {}).get(module, {})
        for name in set(IDENT_RE.findall(code)) & self.table_index.keys():
            if name in local:
                continue     # a parameter / local of that name, not the table
            if not re.search(rf"(?<![\w.>])(?<!->){name}\b", code):
                continue     # only ever a member (`Policy->Fan.FanData[i]`)
            found = self.table_candidates(name, module, file)
            if found and found[0][2] != file and (name in file_level or (found[0][1] != module and name in own_globals)):
                continue     # this file / module has its own variable of that name (`DRIVE *mDrives = NULL;`)
            if len(found) == 1:
                line = next((fn["line"] + k for k, l in enumerate(code.splitlines()) if re.search(rf"\b{name}\b", l)), None)
                # A table in a header only matches by name: any package could have one called that.
                conf = "exact" if found[0][1] else "guess"
                self.edge(fid, found[0][0], "uses_table", conf, file, line, self.snippet(file, line) if line else "")

    def table_entries(self):
        """`table_fn`: functions listed in a data table's rows (command tables, callback lists)."""
        for name, hits in self.table_index.items():
            for tid, module, file, rows in hits:
                if not module:
                    continue
                for line, text in rows:
                    idents = set(IDENT_RE.findall(text))
                    self.__dict__.setdefault("_table_idents", [set()])[0].update(idents)
                    for ident in idents:
                        if ident in NOT_FUNC or ident.isupper():
                            continue
                        targets, _ = self.resolve(module, ident, file)
                        if len(targets) == 1:
                            self.edge(tid, targets[0], "table_fn", "exact", file, line, self.snippet(file, line))

    def entry_edges(self):
        for rec in self.modules.values():
            for name in rec["info"]["entry"]:
                targets, confidence = self.resolve(rec["id"], name)
                if targets:
                    for t in targets[:self.limit_names]:
                        self.edge(rec["id"], t, "entry", confidence, self.rel(rec["inf"]))
                else:
                    self.unresolved(self.rel(rec["inf"]), None, name, "entry_not_found")

    def pcd_rule(self, fid, file, call):
        name = call["name"]
        kind = "reads_pcd" if self.pcd_read.match(name) else "writes_pcd" if self.pcd_write.match(name) else None
        if kind and call["args"]:
            first = call["args"][0].strip()
            token = last_ident(first.split(",")[0]) or first
            # `PcdGet8 (X)` pastes X into `_PCD_GET_MODE_8_X`: any bare token name is a PCD, `Pcd` prefix or
            # not. `*Ex (Guid, Token)` takes the token space first, so the name check stays there.
            plain = re.fullmatch(r"[A-Za-z_]\w*", first) and "Ex" not in name
            if token.startswith("Pcd") or plain:
                pid = self.node(f"pcd:{token}", "pcd", token)
                self.edge(fid, pid, kind, "exact", file, call["line"], self.snippet(file, call["line"]))

    def apply_rule(self, fid, module, file, name, args, line, member, receiver):
        rule = self.rule_by_name.get(name)
        if not rule or (rule.get("memberOnly") and not member):
            return False
        if rule.get("receiverPattern") and not re.search(rule["receiverPattern"], receiver):
            return False
        if member and rule.get("memberArgShift"):
            args = args[rule["memberArgShift"]:]
        snip = self.snippet(file, line)

        def arg(i):
            return args[i] if i is not None and 0 <= i < len(args) else ""

        def guids(text):
            return GUID_RE.findall(text)

        kind = rule["edge"]
        if "pairsFrom" in rule:
            items = args[rule["pairsFrom"]:]
            for g_text, inst in zip(items[0::2], items[1::2]):
                for g in guids(g_text):
                    self.edge(fid, self.guid_node(g), kind, "rule", file, line, snip)
                    if last_ident(inst):
                        self.instances[g].add((module, last_ident(inst)))
                        self.note_handoff(fid, inst)
            return True
        if "ppiListArg" in rule or "notifyListArg" in rule:
            var = last_ident(arg(rule.get("ppiListArg", rule.get("notifyListArg"))))
            if "ppiListArg" in rule:
                self.note_handoff(fid, arg(rule["ppiListArg"]))
            entries = self.descriptor_entries(module, var)
            for flags, g, target in entries:
                if "ppiListArg" in rule:
                    self.edge(fid, self.guid_node(g), "installs", "rule", file, line, snip)
                    if last_ident(target):
                        self.instances[g].add((module, last_ident(target)))
                        self.note_handoff(fid, target, module)
                else:
                    self.notify_edge(fid, module, file, line, snip, self.guid_node(g), target, "notify")
            if not entries:
                self.unresolved(file, line, var or name, "descriptor_not_found")
            return True
        if "fnArg" in rule:
            target_node = None
            guid_text = arg(rule.get("guidArg"))
            found = guids(guid_text)
            local = (getattr(self, "fn_info", {}).get(fid) or {}).get("vars") or {}
            named = last_ident(guid_text)
            if found:
                target_node = self.guid_node(found[0])
            elif rule.get("guidArg") is not None and named and named != "NULL":
                # A GUID we cannot name (`&LocalGuid` set from a macro, a GUID global with another
                # naming style): never the root SMI / generic event, which is what NULL means.
                if named.startswith("g") and named not in local:
                    target_node = self.guid_node(named)
                else:
                    self.unresolved(file, line, guid_text[:60], "guid_not_resolved")
            elif rule.get("eventFromReceiver"):
                ev = last_ident(receiver) or receiver
                target_node = self.node(f"event:{ev}", "smi" if kind == "smi_handler" else "event", ev)
            else:
                ev = rule.get("event")
                if "eventFromArg" in rule:
                    text = arg(rule["eventFromArg"])
                    ev = next((v for k, v in self.rules.get("eventTypes", {}).items() if k in text), ev or "Event")
                ev = ev or "Event"
                target_node = self.node(f"event:{ev}", "smi" if kind == "smi_handler" else "event", ev)
            # Same name, other signature (C helper vs C++ method): pick the position by argument count.
            fn_index = int((rule.get("fnArgByCount") or {}).get(str(len(args)), rule["fnArg"]))
            if fn_index >= len(args):
                self.stats["notify.arg_missing"] += 1
                return True
            fn_text = self.callback_arg(args, fn_index)
            if fn_text is None:
                self.stats["notify.null"] += 1
                return True
            self.notify_edge(fid, module, file, line, snip, target_node, fn_text, kind)
            return True
        for g in ([rule["guid"]] if rule.get("guid") else guids(arg(rule.get("guidArg")))):
            self.edge(fid, self.guid_node(g), kind, "rule", file, line, snip)
            if rule.get("instanceArg") is not None and last_ident(arg(rule["instanceArg"])):
                self.instances[g].add((module, last_ident(arg(rule["instanceArg"]))))
                self.note_handoff(fid, arg(rule["instanceArg"]))
            if rule.get("bindArg") is not None and last_ident(arg(rule["bindArg"])):
                self.bindings[module][last_ident(arg(rule["bindArg"]))].add(g)
                copies = (self.fn_info.get(fid) or {}).get("varCopies") or {}
                if hasattr(self, "console_vars") and any(
                        h in a or h in (copies.get(last_ident(a) or "") or "") for a in args for h in CONSOLE_HANDLES):
                    self.console_vars[module].add(last_ident(arg(rule["bindArg"])))
        return True

    def note_handoff(self, fid, text, module=None):
        """`&Dev->PciIo` (or `Dev`) given to an install / register call, a PPI descriptor or returned to the
        caller: objects of Dev's type are real interface instances. Private structs that embed a protocol
        but never leave their library are not (see `register` in build_providers)."""
        if not hasattr(self, "handed_types"):
            self.handed_types, self.handed_vars = set(), set()
        text = CAST_PREFIX.sub("", (text or "").strip()).lstrip("&( ")
        m = RECEIVER_IDENT.match(text)
        if not m or m[0] == "NULL":
            return
        root = m[0]
        info = (getattr(self, "fn_info", {}) or {}).get(fid) if fid else None
        module = module or (info or {}).get("module")
        if module:
            self.handed_vars.add((module, root))
        t = self.chain_type(info, info["file"], root) if info else ""
        if not t and module:
            g = self.find_global(module, root) if module in self.modules else None
            t = g["type"] if g else ""
        if t:
            self.handed_types.add(self.struct_key(t))

    def callback_arg(self, args, index):
        """The callback argument. Wrappers and old library versions put the TPL / event type where the rule
        expects the function, so a constant there makes us look at the neighbours. None = NULL (unregister)."""
        def text(i):
            return args[i].strip() if 0 <= i < len(args) else ""
        first = text(index)
        if re.fullmatch(r"\(?\s*(?:\(\s*\w+\s*\**\s*\)\s*)?NULL\s*\)?", first):
            return None
        if last_ident(first):
            return first
        for i in (index + 1, index - 1, index + 2):
            if last_ident(text(i)) and not text(i).lstrip().startswith("&"):
                self.stats["notify.arg_shifted"] += 1
                return text(i)
        return first

    def notify_edge(self, fid, module, file, line, snip, source_node, fn_text, kind):
        name = last_ident(fn_text)
        local = ((getattr(self, "fn_info", {}).get(fid) or {}).get("vars") or {}) if fid else {}
        if name in local:
            # A parameter or local variable holding the callback, not a function of that name.
            self.unresolved(file, line, name, "callback_is_variable")
            return
        targets, _ = self.resolve(module, name, file) if name else ([], "")
        if len(targets) == 1:
            if source_node:
                self.edge(source_node, targets[0], kind, "rule", file, line, snip)
            if fid:
                self.edge(fid, targets[0], "registers", "rule", file, line, snip)
                self.__dict__.setdefault("reg_sites", []).append((fid, file, line))
        else:
            self.unresolved(file, line, name or fn_text[:60], "callback_not_found")

    def descriptor_entries(self, module, var):
        """Entries `(flags, guid, target)` of a PPI / notify descriptor global."""
        g = self.find_global(module, var)
        if not g:
            return []
        init = g["init"]
        rows = init if init and isinstance(init[0], list) else [init]
        out = []
        for row in rows:
            if isinstance(row, list) and len(row) >= 3:
                found = GUID_RE.findall(str(row[1]))
                if found:
                    out.append((row[0], found[0], str(row[2])))
        return out

    def find_global(self, module, var):
        if var in self.globals[module]:
            return self.globals[module][var]
        for lib in self.modules[module]["libIds"]:
            if var in self.globals[lib]:
                return self.globals[lib][var]
        return None

    def global_notify_lists(self):
        """Notify descriptors that are registered indirectly (e.g. through a library) still produce edges."""
        for module, table in self.globals.items():
            for name, g in table.items():
                if "NOTIFY" not in json.dumps(g["init"]):
                    continue
                for flags, guid, target in self.descriptor_entries(module, name):
                    targets, _ = self.resolve(module, last_ident(target))
                    if "NOTIFY" in str(flags) and not (len(targets) == 1 and
                                                       (f"guid:{guid}", targets[0], "notify") in self.edge_pairs):
                        self.notify_edge(None, module, g["file"], g["line"], self.snippet(g["file"], g["line"]),
                                         self.guid_node(guid), target, "notify")

    # ---------- stage 4: protocol member calls ----------
    def struct_key(self, type_name):
        seen = 0
        while type_name in self.aliases and type_name not in self.structs and seen < 5:
            type_name, seen = self.aliases[type_name], seen + 1
        return type_name

    def struct_members(self, type_name):
        return self.structs.get(self.struct_key(type_name))

    def init_map(self, type_name, init, count=True):
        """Member -> initialiser value. Designated initialisers (`.Read = PciRead`) map by name; positional
        ones only when the counts match: one member too many or too few in the parsed struct (a field under
        `#ifdef`, a macro-declared field) would otherwise shift every function onto its neighbour."""
        members = self.struct_members(type_name)
        if not members or not isinstance(init, list):
            return {}
        if any(isinstance(v, str) and DESIGNATED.match(v) for v in init):
            out = {}
            for v in init:
                m = DESIGNATED.match(v) if isinstance(v, str) else None
                if m and m[1] in members:
                    value = m[2].strip()
                    out[m[1]] = cscan.parse_initializer(value) if value.startswith("{") else value
            return out
        if len(init) != len(members):
            if count:
                self.stats["members.init_count_mismatch"] += 1
            return {}
        return dict(zip(members, init))

    def chain_type(self, fn, file, chain_text):
        """Declared type of `a`, `a->b` or `a.b.c` (the struct that owns the next member), or ""."""
        chain = RECEIVER_IDENT.findall(re.sub(r"\[[^\]]*\]", "", chain_text or ""))
        if not chain:
            return ""
        first = chain[0]
        t = (fn.get("vars") or {}).get(first) or self.file_vars.get(file, {}).get(first) or ""
        if not t:
            g = self.globals.get(fn.get("module", ""), {}).get(first)
            t = g["type"] if g else ""
        if not t and "::" in fn.get("name", ""):
            # A C++ data member used inside a method: `mSpin->SetStyle()` in `CPage::Build`.
            for cls in self.class_chain(fn["name"].rsplit("::", 1)[0]):
                t = self.class_fields.get(cls, {}).get(first, "")
                if t:
                    break
        for member in chain[1:]:
            if not t:
                return ""
            t = self.member_types.get(self.struct_key(t), {}).get(member, "")
        return self.struct_key(t) if t else ""

    def phases(self, module):
        phase = self.modules[module].get("phase")
        return {phase} if phase else self.lib_phases.get(module, set())

    def same_phase(self, fid, candidates):
        """Same source built for several phases (DXE / MM, PEI / DXE libraries): prefer the candidates in
        the caller's phase. A library's phase is the phase of the modules that link it."""
        mine = self.phases(self.fn_info[fid]["module"])
        if mine and len(candidates) > 1:
            same = {c for c in candidates if self.phases(self.fn_info[c]["module"]) & mine}
            if same:
                return same
        return set(candidates)

    # ----- providers: every place that fills a struct's function-pointer members -----
    def build_providers(self):
        """(module, root, struct type) -> {member path: fn}. Roots are globals with an initialiser (nested
        initialisers too: `mPciIo.Pci.Read`) and the left side of `x.A.B = Fn;`. Each nested struct is also
        registered under its own type, so `PciIo->Pci.Read` and `Access->Read` both find it."""
        self.providers = {}
        self.fn_consts = defaultdict(dict)    # implementation fn -> {constant field of its object: value}
        self.lib_phases = defaultdict(set)
        self.linked = {lib for rec in self.modules.values() for lib in rec["libIds"]}
        for rec in self.modules.values():
            if rec.get("phase"):
                for lib in rec["libIds"]:
                    self.lib_phases[lib].add(rec["phase"])

        # Interface types: what gets installed as a protocol / PPI, plus `*_PROTOCOL` / `*_PPI` structs.
        installed = set()
        for insts in self.instances.values():
            for module, var in insts:
                g = self.find_global(module, var)
                if g:
                    installed.add(self.struct_key(g["type"]))
        def top_iface(t):
            t = self.struct_key(t) if t else ""
            return bool(t) and (t in installed or t.upper().endswith(("_PROTOCOL", "_PPI")))
        self.top_iface = top_iface
        iface_parts = set()
        for t in list(self.member_types):
            if top_iface(t):
                todo = [t]
                while todo:
                    cur = todo.pop()
                    for sub in self.member_types.get(self.struct_key(cur), {}).values():
                        k = self.struct_key(sub)
                        if k and k not in iface_parts and k in self.structs:
                            iface_parts.add(k)
                            todo.append(k)
        self.iface_parts = iface_parts

        # Returned / stored through an out pointer: counts only when what leaves is an interface
        # (`*PciIo = &Dev->PciIo;`), not any field (`*Buffer = &Dev->Data;`).
        for fid, chain in getattr(self, "body_handoffs", ()):
            info = self.fn_info.get(fid)
            if info and top_iface(self.chain_type(info, info["file"], chain)):
                self.note_handoff(fid, chain)
        handed_types = getattr(self, "handed_types", set())
        handed_vars = getattr(self, "handed_vars", set())
        installed_vars = {mv for insts in self.instances.values() for mv in insts}

        def register(module, root, root_type, path, fn, hook, file, line, origin=None):
            t, name = root_type, root
            # Per object, not per type: the root is itself a protocol / installed object, or its type /
            # variable is handed out somewhere (installed, put in a PPI descriptor, returned).
            root_out = top_iface(root_type) or (module, root) in installed_vars or (module, root) in handed_vars \
                or (bool(root_type) and self.struct_key(root_type) in handed_types)
            for j in range(len(path)):
                anchored = root_out
                if t:
                    # Same variable name, different objects (`Ctx` in two constructors): keep them apart.
                    key = (module, name, self.struct_key(t), self.struct_key(root_type) if root_type else "")
                    p = self.providers.setdefault(key, {"module": module, "root": root, "name": name,
                                                        "type": self.struct_key(t), "paths": {}, "hook": hook,
                                                        "file": file, "line": line, "files": set(), "fns": set(),
                                                        "rootType": self.struct_key(root_type)})
                    p["paths"].setdefault(tuple(path[j:]), fn)
                    p["hook"] = p["hook"] and hook
                    # Reached through a protocol / PPI object (`PciIo.Pci`), not a private struct that
                    # merely reuses the access type (`PrivateDev->Pci` of a private device).
                    p["anchored"] = p.get("anchored", False) or anchored
                    p["embedded"] = j > 0
                    p["files"].add(file)
                    if origin:
                        p["fns"].add(origin)
                t = self.member_types.get(self.struct_key(t), {}).get(path[j], "") if t else ""
                name = f"{name}.{path[j]}"

        for module, table in self.globals.items():
            for var, g in table.items():
                if not isinstance(g["init"], list):
                    continue
                todo = [(g["type"], g["init"], [])]
                while todo:
                    t, init, path = todo.pop()
                    if len(path) > 6:
                        continue
                    types = self.member_types.get(self.struct_key(t), {})
                    level, consts = [], {}
                    for member, value in self.init_map(t, init, count=not path).items():
                        if isinstance(value, list):
                            todo.append((types.get(member, ""), value, path + [member]))
                            continue
                        name = last_ident(value)
                        targets, _ = self.resolve(module, name) if name else ([], "")
                        if len(targets) == 1:
                            register(module, var, g["type"], path + [member], targets[0], False, g["file"], g["line"])
                            level.append(targets[0])
                        else:
                            # Constants are often all-caps macros (`FEATURE_IFACE_X_GUID`), which
                            # last_ident() skips as function names: keep them for the guard (#75).
                            const = name or ([t for t in IDENT_RE.findall(value or "") if t not in NOT_FUNC] or [""])[-1]
                            if const:
                                consts[member] = const
                    for target in level:
                        # The object's constant fields (`Interface = SD_INTERFACE_GUID`), for guards (#67).
                        self.fn_consts[target].update(consts)
        for fid, module, file, target, member, impl in self.member_assigns:
            text = re.sub(r"\[[^\]]*\]", "", target)
            chain = RECEIVER_IDENT.findall(text)
            if not chain:
                continue
            ops = re.findall(r"->|\.", text)
            root = chain[0]
            # Overriding a member of someone else's instance (`gST->ConOut->SetMode = Hook`, a pointer we
            # located) is a hook, not an implementation of that protocol.
            hook = root in self.service_roots or root in self.bindings[module] or "->" in ops[1:]
            if not hook:
                # `mOriginal = X->SetMode;  X->SetMode = MySetMode;`: saving the old value first makes it a hook.
                info = self.fn_info[fid]
                body = "\n".join(self.raw_lines.get(file, [])[info["line"] - 1:info["end"]])
                path_re = r"\s*(?:->|\.)\s*".join(map(re.escape, chain))
                hook = bool(re.search(rf"=\s*(?:\([^()]*\)\s*)?{path_re}\s*(?:->|\.)\s*{re.escape(member)}\s*;", body))
            root_type = self.chain_type(self.fn_info[fid], file, root)
            if not hook and len(chain) == 1 and self.top_iface(root_type) and root not in (info.get("varAssigns") or {}) \
                    and not self.find_global(module, root) and \
                    re.search(rf"\b{re.escape(root)}\s*->\s*{re.escape(member)}\s*=", body):
                # `ConOut->SetMode = MySetMode;` through a pointer to a protocol we did not build here:
                # patching an existing instance, not implementing one.
                hook = True
            register(module, root, root_type, chain[1:] + [member], impl, hook, file, None, origin=fid)
        # Catch-all stubs: one function filling 3+ members (and at least half) of the same object.
        self.stub_fns = defaultdict(set)
        self.richness = {}
        by_type = defaultdict(list)
        for p in self.providers.values():
            by_type[p["type"]].append(p)
            if p["name"] != p["root"]:
                continue
            counts = defaultdict(int)
            for fn in p["paths"].values():
                counts[fn] += 1
            stubs = {fn for fn, c in counts.items() if c >= 3 and c * 2 >= len(p["paths"])}
            key = (p["module"], p["root"])
            self.stub_fns[key] |= stubs
            self.richness[key] = max(self.richness.get(key, 0), len(set(p["paths"].values()) - stubs))
        self.providers_by_type = by_type
        self.providers_by_module = defaultdict(list)
        self.providers_by_name = defaultdict(list)
        self.providers_by_path = defaultdict(list)
        for p in self.providers.values():
            self.providers_by_module[p["module"]].append(p)
            self.providers_by_name[(p["module"], p["name"])].append(p)
            for path in p["paths"]:
                self.providers_by_path[path].append(p)
        self.stats["members.providers"] = len(self.providers)
        self.stats["members.stub_fns"] = sum(len(v) for v in self.stub_fns.values())

    def pick(self, fid, candidates, path, ctx=None):
        """Implementations of member `path` among provider candidates: no catch-all stubs, real instances
        before hooks, fully populated objects before partial ones, the caller's own module and libraries
        first, then the caller's phase. Returns (fn ids, in caller scope)."""
        found = []
        for p in candidates:
            fn = p["paths"].get(path)
            key = (p["module"], p["root"])
            if fn and fn not in self.stub_fns.get(key, ()):
                found.append((p, fn, self.richness.get(key, 0)))
        if not found:
            return set(), False
        found = [f for f in found if not f[0]["hook"]]   # hooks on someone else's instance are never the implementation
        # A part of a protocol (`EFI_PCI_IO_PROTOCOL_ACCESS`) is implemented only where it sits inside one.
        found = [f for f in found if self.usable(f[0])]
        # Libraries nobody links (a Null variant built for another platform) implement nothing here.
        found = [f for f in found if f[0]["module"] in self.linked or not self.modules[f[0]["module"]].get("isLib")]
        if not found:
            return set(), False
        # PEI (and SEC) code never calls into DXE / SMM / BDS images, nor the other way round.
        mine = self.phases(self.fn_info[fid]["module"])
        side = lambda ph: "pei" if ph and ph <= {"SEC", "PEI"} else "dxe" if ph and ph <= {"DXE", "SMM", "BDS"} else ""
        if side(mine):
            kept = [f for f in found if side(self.phases(f[0]["module"])) in ("", side(mine))]
            if len(kept) < len(found):
                self.stats["members.other_phase_dropped"] += len(found) - len(kept)
            found = kept
            if not found:
                return set(), False
        # A library's own global that it never installs or hands out (`Xhc->PciIo = &mXhciPciIo;` inside
        # the library) only serves that library: callers elsewhere hold someone else's object (F2a).
        public = [f for f in found if not self.private_lib_instance(f[0], self.fn_info[fid]["module"])]
        if public and len(public) < len(found):
            self.stats["members.private_lib_instance_dropped"] += len(found) - len(public)
            found = public
        best = max(f[2] for f in found)
        if best >= 6:
            found = [f for f in found if f[2] * 3 >= best]
        module = self.fn_info[fid]["module"]
        scope = {module, *self.modules[module]["libIds"]}
        local = [f for f in found if f[0]["module"] in scope]
        if local:
            return self.prefer(fid, local, ctx), True
        return self.same_phase(fid, self.prefer(fid, found, ctx)), False

    def private_lib_instance(self, p, caller_module):
        """p fills a global of a library that never installs or hands it out, and the caller is not in that
        library (or the module that links it)."""
        if not hasattr(self, "_out_vars"):
            self._out_vars = {mv for insts in self.instances.values() for mv in insts} | set(getattr(self, "handed_vars", ()))
        rec = self.modules.get(p["module"]) or {}
        return bool(rec.get("isLib") and p["module"] not in {caller_module, *self.modules[caller_module]["libIds"]}
                    and (p["module"], p["root"]) not in self._out_vars
                    and self.globals.get(p["module"], {}).get(p["root"]))

    def usable(self, p):
        """A protocol (or a part of one) embedded in a private struct (`Dev->Access.PciIo.Pci.Read = ...`) is
        an implementation only when that struct's objects are handed out; a top-level object of a protocol
        type is one by itself."""
        iface = p["type"] in self.iface_parts or self.top_iface(p["type"])
        if p.get("embedded"):
            return p.get("anchored", False) or not iface
        return p["type"] not in self.iface_parts or p.get("anchored", False) or self.top_iface(p["type"])

    def prefer(self, fid, found, ctx):
        """Narrow same-member candidates by where the receiver object came from: the struct type a pointer
        field was set to (`Port->Access = &Sideband.Access`), the function that built it
        (`Reader = PkgReaderCtor (...)`), then the caller's own file. A preference that would leave
        nothing is skipped."""
        ctx = ctx or {}
        steps = [
            lambda p: p["rootType"] in ctx.get("types", ()) or p["type"] in ctx.get("types", ()),
            lambda p: bool(p["fns"] & ctx.get("fns", set())),
            lambda p: self.fn_info[fid]["file"] in p["files"],
        ]
        for keep in steps:
            narrowed = [f for f in found if keep(f[0])]
            if narrowed and len(narrowed) < len(found):
                found = narrowed
        return {f[1] for f in found}

    def call_context(self, fid, module, chain):
        """Where the receiver object came from, as hints for `prefer`: struct types it was taken from
        (`Access = &Sb.Access;`, `Port->Access = &Sb.Access;`, `R = Get ()` with `return &Ctx->Reader;`)
        and the functions that built it (and what they call)."""
        fn = self.fn_info[fid]
        scope = {module, *self.modules[module]["libIds"]}
        types, fns = set(), set()
        if not chain:
            return {"types": types, "fns": fns}
        field_makers = []
        if len(chain) >= 2:
            ft, fm = self.field_origin(chain[-1], scope)
            # Same struct, several access fields (`Cfg.SidebandAccess`, `Cfg.PciAccess`): what *this* field
            # was set to, narrowed by the field's own declared type when it names a wrapper struct.
            declared = self.chain_type(fn, fn["file"], "->".join(chain))
            if declared and len(ft) > 1:
                ft = {t for t in ft if t == declared or declared in self.member_types.get(t, {}).values()} or ft
            elif declared and not ft:
                ft = {declared}
            types |= ft
            field_makers += fm
        root = chain[0]
        own = lambda key: (fn.get(key) or {}).get(root)
        alias = (fn.get("varAliases") or {}).get(root)
        if alias and not any(own(k) for k in ("varAssigns", "varCopies", "callAssigns", "memberCallAssigns")):
            root = alias   # `LocalReader = Reader;  LocalReader->Read (...)`: follow Reader instead
        value = (fn.get("varAssigns") or {}).get(root)
        copy = (fn.get("varCopies") or {}).get(root)
        if copy and not value:
            # `Access = Dev->Controller->CfgAccess;  Access->Read16 (...)`: whatever that last field was pointed
            # at, for every member called through it (Read16 / Read32 / Write32 alike).
            ft, fm = self.field_origin(RECEIVER_IDENT.findall(copy)[-1], scope)
            types |= ft
            field_makers += fm
        if value:
            t = self.chain_type(fn, fn["file"], RECEIVER_IDENT.findall(value)[0])
            if t:
                types.add(self.struct_key(t))
        makers = list(field_makers)
        maker = (fn.get("callAssigns") or {}).get(root)
        if maker:
            makers = self.resolve(module, maker, fn["file"])[0][:3]
        member_maker = (fn.get("memberCallAssigns") or {}).get(root)
        if member_maker:
            makers += self.member_makers(fid, module, member_maker)
        params = fn.get("params") or []
        if not (value or copy or maker or member_maker) and root in params and getattr(self, "_ctx_depth", 0) == 0:
            # `Check (Pkg->Reader (Pkg), ...)` then `Reader->Read (...)` inside Check: the object comes from
            # what the callers pass for this parameter.
            idx = params.index(root)
            for cfid, i, a in getattr(self, "param_args", {}).get(fn["name"], ())[:12]:
                if i != idx or cfid not in self.fn_info:
                    continue
                caller = self.fn_info[cfid]
                cmod = caller["module"]
                a = CAST_PREFIX.sub("", a).strip()
                if re.fullmatch(r"[A-Za-z_]\w*", a):
                    # `Writer = Obj->Writer (Obj);  Routine (Writer, ...)`: look at how the caller built it.
                    mk = (caller.get("memberCallAssigns") or {}).get(a)
                    if mk:
                        makers += self.member_makers(cfid, cmod, mk)
                    elif (caller.get("callAssigns") or {}).get(a):
                        makers += self.resolve(cmod, caller["callAssigns"][a], caller["file"])[0][:3]
                    elif (caller.get("varAssigns") or {}).get(a):
                        t = self.chain_type(caller, caller["file"], RECEIVER_IDENT.findall(caller["varAssigns"][a])[0])
                        if t:
                            types.add(self.struct_key(t))
                    continue
                if a.startswith("&"):
                    t = self.chain_type(caller, caller["file"], a.lstrip("& "))
                    if t:
                        types.add(self.struct_key(t))
                    continue
                head = a.split("(", 1)[0].strip()
                if "->" in head or "." in head:
                    makers += self.member_makers(cfid, cmod, head)
                else:
                    makers += self.resolve(cmod, head, caller["file"])[0][:3]
        for m in makers:
            fns.add(m)
            info = self.fn_info[m]
            for ret in info.get("returns", ()):
                t = self.chain_type(info, info["file"], RECEIVER_IDENT.findall(ret)[0])
                if t:
                    types.add(self.struct_key(t))
            for call in info.get("calls", ())[:50]:
                sub, _ = self.resolve(info["module"], call["name"], info["file"])
                if len(sub) == 1:
                    fns.add(sub[0])
        return {"types": types, "fns": fns}

    def field_origin(self, field, scope):
        """What a pointer field was set to (`X->Field = &Obj.Access;`, `X->Field = MakeAccess (...);`): struct
        types and maker functions, from the caller's own modules first; from anywhere when they say nothing
        and the whole build agrees on at most two answers (the field is set in a library the caller does
        not link directly, e.g. a controller-info library)."""
        origins = getattr(self, "ptr_origins", {}).get(field, ())
        makers = getattr(self, "ptr_makers", {}).get(field, ())
        types = {t for m, t in origins if m in scope}
        fns = [f for m, f in makers if m in scope]
        if not types and not fns:
            every = {t for _, t in origins}
            every_fns = sorted({f for _, f in makers})
            if len(every) + len(every_fns) <= 2:
                types, fns = every, every_fns
        return types, fns[:3]

    def member_makers(self, fid, module, expr):
        """`Obj->Reader` (the callee of `R = Obj->Reader (Obj)`): resolve that call first (one level only),
        so the caller can look at what it returns."""
        if getattr(self, "_ctx_depth", 0):
            return []
        self._ctx_depth = 1
        try:
            fn = self.fn_info[fid]
            scope = {module, *self.modules[module]["libIds"]}
            parts = RECEIVER_IDENT.findall(expr)
            ops = re.findall(r"->|\.", expr)
            if len(parts) < 2:
                return []
            recv, member, op = parts[:-1], parts[-1], ops[-1] if ops else "->"
            bound = self.bound_impls(fid, module, recv, ops[:-1], op, member, list(scope))
            if bound is None:
                t = self.chain_type(fn, fn["file"], "->".join(recv))
                bound = self.typed_impls(fid, t, (member,)) if t else (set(), "")
            return sorted(bound[0])[:3]
        finally:
            self._ctx_depth = 0

    def bound_impls(self, fid, module, chain, ops, call_op, member, scope):
        """`X->A.B(...)` with X (or a pointer further along, reached through `->`) bound to a protocol by
        Locate/Handle/OpenProtocol: implementations from the modules that install that protocol only.
        Returns (fn ids, confidence) or None when nothing in the chain is bound."""
        after = ops + [call_op]   # the operator after each name: only `name->` can be a protocol pointer
        for k in range(len(chain)):
            if k and after[k] != "->":
                continue
            guids = set()
            for m in scope:
                guids |= self.bindings[m].get(chain[k], set())
            if not guids:
                continue
            path = tuple(chain[k + 1:] + [member])
            installers = {m for g in guids for m, _ in self.instances.get(g, ())}
            roots = {(m, v) for g in guids for m, v in self.instances.get(g, ())}
            types = {p["type"] for r in roots for p in self.providers_by_name.get(r, ())}
            want = self.chain_type(self.fn_info[fid], self.fn_info[fid]["file"], "->".join(chain[:k + 1]))
            if want:
                types.add(want)
            candidates = [p for m in installers for p in self.providers_by_module.get(m, ())
                          if (p["module"], p["name"]) in roots or p["type"] in types]
            impls, _ = self.pick(fid, candidates, path, self.call_context(fid, module, chain))
            if len(impls) > self.limit_names:
                return set(), ""
            modules = {self.fn_info[f]["module"] for f in impls}
            return impls, "rule" if len(modules) == 1 else "guess"
        return None

    def typed_impls(self, fid, recv_type, path, chain=()):
        """Receiver type known, nothing bound: providers of that struct type."""
        ctx = self.call_context(fid, self.fn_info[fid]["module"], list(chain)) if chain else None
        impls, local = self.pick(fid, self.providers_by_type.get(recv_type, ()), path, ctx)
        if not impls or len(impls) > self.limit_names:
            return set(), ""
        return impls, "rule" if local and len(impls) == 1 else "guess"

    def untyped_impls(self, fid, file, chain, member):
        """Nothing bound, receiver type unknown: providers of any one struct type that have the same
        member path (`Io.Read` exists in PciIo and CpuIo2, so a path shared by two types is ambiguous)."""
        path = tuple(chain[1:] + [member]) if len(chain) >= 2 else (member,)
        for cut in range(len(path)):
            sub = path[cut:]
            if len(sub) < 2 and cut:
                break
            candidates = [p for p in self.providers_by_path.get(sub, ()) if not p["hook"]]
            if not candidates:
                continue
            if len({p["type"] for p in candidates}) > 1:
                self.stats["members.ambiguous_owner"] += 1
                return set()
            impls, _ = self.pick(fid, candidates, sub, self.call_context(fid, self.fn_info[fid]["module"], chain))
            fn = self.fn_info[fid]
            if fn["file"].lower().endswith(CPP_EXT) or "::" in fn["name"]:
                # A C++ `obj->Name()` is a method call: a free function called Name is not it.
                impls = {f for f in impls if self.fn_info[f]["name"] != member}
            return impls if len(impls) <= self.limit_names else set()
        return set()

    def console_taint(self):
        """Interfaces opened on gST->Console*Handle, followed across functions (#65): `H = gST->ConsoleInHandle;
        HandleProtocol (H, &Guid, (VOID **) &gTextInEx);` in one function taints gTextInEx for every function of
        the module; when the output is the function's own `OUT VOID **Out` parameter, whatever its callers
        pass there is tainted too. Read straight from the source, so a call the rule table missed still counts."""
        if not hasattr(self, "console_vars"):
            self.console_vars = defaultdict(set)
        self.console_field_sets = defaultdict(int)   # field -> times it was set from a console interface
        self.other_field_sets = {}                    # field -> times it was set from something else
        handles = "|".join(CONSOLE_HANDLES)
        outs = defaultdict(set)    # function name -> parameter indexes that receive a console interface
        for fid, fn in self.fn_info.items():
            lines = self.raw_lines.get(fn.get("file"), [])
            if not fn.get("line") or not lines:
                continue
            body = "\n".join(lines[fn["line"] - 1:fn.get("end") or fn["line"]])
            if "Protocol" not in body:
                continue
            tainted = {v for v, src in (fn.get("varCopies") or {}).items() if re.search(handles, src or "")}
            tainted |= {m[1] for m in re.finditer(rf"\b([A-Za-z_]\w*)\s*=\s*[^;=]*\b(?:{handles})\b", body)}
            for m in re.finditer(r"\b(HandleProtocol|OpenProtocol|LocateProtocol)\s*\(", body):
                close = cscan.match_brace(body, m.end() - 1, "(", ")")
                args = cscan.split_args(body[m.end():close]) if close > m.end() else []
                if len(args) < 3:
                    continue
                first = args[0].replace(" ", "")
                out = re.sub(r"^\(\s*[^()]*\)\s*", "", args[2].strip()).strip("() ")
                name = (IDENT_RE.findall(out) or [""])[-1]
                field = name if name and ("->" in out or "." in out) else None
                on_console = m[1] != "LocateProtocol" and (
                    re.search(handles, first) or last_ident(first) in tainted or first in tainted)
                # Only the console interfaces the splitter publishes on its handle count; another protocol
                # opened on gST->ConsoleInHandle (or one located anywhere) is not the console (Round-12 A3).
                console_guid = CONSOLE_GUID.search(args[0 if m[1] == "LocateProtocol" else 1])
                if not (on_console and console_guid):
                    if field:
                        self.other_field_sets[field] = self.other_field_sets.get(field, 0) + 1
                    continue
                if field:
                    # `(VOID **) &Private->TextInEx`: that field holds the console interface.
                    self.console_field_sets[field] += 1
                    continue
                if not name:
                    continue
                params = fn.get("params") or []
                if not out.startswith("&") and name in params:
                    outs[fn["name"]].add(params.index(name))
                elif name not in (fn.get("vars") or {}) and name not in params:
                    # A global: the tie holds in every function (a local is handled where the rule sees it).
                    self.console_vars[fn["module"]].add(name)
                    self.stats["members.console_taint"] += 1
        for _ in range(4):
            # Forwarding (#65, Round-12 A3): `*Out = Private->TextInEx;`, `mTextIn = (VOID *) gST->ConIn;`,
            # `Dev->TextIn = mTextInEx;` carry the console interface on; repeat until nothing new.
            if not self.console_out_params(outs) | self.console_forward(outs):
                break

    def console_out_params(self, outs):
        """Callers of a function whose `OUT` parameter receives a console interface: what they pass there."""
        changed = False
        for fid, fn in self.fn_info.items():
            for call in fn.get("calls") or ():
                for index in outs.get(call["name"], ()):
                    if index >= len(call.get("args") or ()):
                        continue
                    arg = call["args"][index]
                    name = (IDENT_RE.findall(arg) or [""])[-1]
                    if not name:
                        continue
                    if "->" in arg or "." in arg:
                        if not self.console_field_sets[name]:
                            changed = True
                        self.console_field_sets[name] += 1
                    elif name not in (fn.get("vars") or {}) and name not in (fn.get("params") or ()) \
                            and name not in self.console_vars[fn["module"]]:
                        self.console_vars[fn["module"]].add(name)
                        self.stats["members.console_taint_param"] += 1
                        changed = True
        return changed

    def console_fields(self):
        """Fields only ever set from a console interface."""
        return {f for f, n in self.console_field_sets.items() if n and not self.other_field_sets.get(f)}

    def console_forward(self, outs):
        changed = False
        assign = re.compile(r"(?<![=!<>+\-*/&|^%])([*]?\s*[A-Za-z_][\w]*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*)\s*=(?!=)\s*([^;]+);")
        fields = self.console_fields()
        if not hasattr(self, "_assign_stmts"):
            # Each function's `lhs = rhs;` statements, read once for every pass.
            self._assign_stmts = []
            for fid, fn in self.fn_info.items():
                lines = self.raw_lines.get(fn.get("file"), [])
                if not fn.get("line") or not lines:
                    continue
                body = "\n".join(lines[fn["line"] - 1:fn.get("end") or fn["line"]])
                body = re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", " ", body, flags=re.S))
                # Only a plain name or field on the right (`(VOID *) Dev->TextInEx`) can carry the interface.
                stmts = [(m[1].replace(" ", ""), m[2]) for m in assign.finditer(body)
                         if PLAIN_REF.fullmatch(re.sub(r"^\(\s*[^()]*\)\s*", "", m[2].strip()).replace(" ", ""))]
                if stmts:
                    self._assign_stmts.append((fn, stmts))
        for fn, stmts in self._assign_stmts:
            module = fn["module"]
            params = fn.get("params") or []
            local = set()
            known = self.console_vars.get(module, set())

            def console(expr):
                e = re.sub(r"^\(\s*[^()]*\)\s*", "", expr.strip()).replace(" ", "").lstrip("&")
                if CONSOLE_FROM.match(e) or e in known or e in local:
                    return True
                parts = re.split(r"->|\.", e)
                return len(parts) > 1 and parts[-1] in fields
            for lhs, rhs in stmts:
                if lhs.startswith("*") and lhs[1:] in params:
                    if console(rhs) and params.index(lhs[1:]) not in outs[fn["name"]]:
                        outs[fn["name"]].add(params.index(lhs[1:]))
                        changed = True
                    continue
                if "->" in lhs or "." in lhs:
                    field = re.split(r"->|\.", lhs)[-1]
                    if console(rhs):
                        if not self.console_field_sets[field]:
                            changed = True
                            fields.add(field)
                        self.console_field_sets[field] += 1
                    elif not re.fullmatch(r"\s*NULL\s*", rhs):
                        self.other_field_sets[field] = self.other_field_sets.get(field, 0) + 1
                    continue
                if not console(rhs):
                    continue
                if lhs in (fn.get("vars") or {}) or lhs in params:
                    local.add(lhs)
                elif lhs not in known:
                    self.console_vars[module].add(lhs)
                    self.stats["members.console_taint"] += 1
                    changed = True
        return changed

    def stage_members(self):
        self.progress("protocol", "解析 Protocol／PPI 成員呼叫")
        self.build_providers()
        self.console_taint()
        for guid, insts in self.instances.items():
            for module, var in insts:
                for p in self.providers_by_name.get((module, var), ()):
                    stubs = self.stub_fns.get((module, var), ())
                    for path, fn in p["paths"].items():
                        if fn not in stubs:
                            self.edge(f"guid:{guid}", fn, "implemented_by", "rule", p["file"], p["line"],
                                      self.snippet(p["file"], p["line"]) if p["line"] else "")
        for fid, module, file, call in self.pending_members:
            member = call["member"]
            receiver = re.sub(r"\[[^\]]*\]", "", call["receiver"])
            chain = RECEIVER_IDENT.findall(receiver) or [""]
            ops = re.findall(r"->|\.", receiver)
            if len(ops) != len(chain) - 1:
                ops = ["->"] * (len(chain) - 1)
            scope = [module, *self.modules[module]["libIds"]]
            kind, confidence = "calls_via_protocol", ""
            if chain[0] not in (self.fn_info[fid].get("vars") or {}) and self.static_never_set(file, chain[0], module):
                # `STATIC PROTO *gp = NULL;` that nothing in the file ever sets: this call never runs.
                self.unresolved(file, call["line"], f"{call['receiver']}->{member}", "static_ptr_never_set")
                continue
            bound = self.bound_impls(fid, module, chain, ops, call.get("op", "->"), member, scope)
            if bound is not None:
                impls, confidence = bound
                if not impls:
                    self.unresolved(file, call["line"], f"{call['receiver']}->{member}", "protocol_impl_not_found")
                    continue
            else:
                recv_type = self.chain_type(self.fn_info[fid], file, receiver)
                fn = self.fn_info[fid]
                cpp = fn["file"].lower().endswith(CPP_EXT) or "::" in fn["name"]
                built = self.builder_impls(fid, module, chain, member)
                shims, sure = (built, True) if built else \
                    self.own_instance_shims(fid, module, file, chain, receiver, member, scope)
                if built:
                    self.stats["members.builder_assigned"] += 1
                if shims:
                    impls, confidence = shims, "rule" if sure else "guess"
                    self.stats["members.own_instance_shim"] += 1
                elif recv_type and (recv_type in self.class_bases or (cpp and recv_type not in self.structs
                                                                    and self.struct_key(recv_type) not in self.structs)):
                    # C++ `obj->Method()`: the class's method, or one inherited from a base. Never a free function.
                    impls = self.method_lookup(module, recv_type, member)
                    if not impls:
                        self.unresolved(file, call["line"], f"{call['receiver']}->{member}", "cpp_method_not_found")
                        continue
                    confidence, kind = "rule", "calls"
                elif recv_type:
                    impls, confidence = self.typed_impls(fid, recv_type, (member,), chain)
                    if not impls and self.console_receiver(fid, module, chain, scope):
                        impls, confidence = self.console_impls(member), "rule"
                    if not impls:
                        self.unresolved(file, call["line"], f"{call['receiver']}->{member}",
                                        "member_type_mismatch" if self.fp_assigns.get(member) else "member_call")
                        continue
                else:
                    impls, confidence = self.untyped_impls(fid, file, chain, member), "guess"
                    if impls and len(chain) >= 2:
                        self.stats["members.nested_guess"] += 1
            slot = SLOT_RECEIVER.match(call["receiver"].replace(" ", "")) if impls else None
            origin = getattr(self, "slot_origins", {}).get((slot[1], slot[2], slot[3])) if slot else None
            if slot and not origin:
                # `mDevs[i].Ptr->Control (...)` with a variable index: any object stored in any slot of that
                # array field, but nothing that was never stored there.
                every = [o for (a, _, f), o in getattr(self, "slot_origins", {}).items() if a == slot[1] and f == slot[3]]
                if every:
                    origin = {"types": set().union(*(o["types"] for o in every)),
                              "guids": set().union(*(o["guids"] for o in every))}
            if origin:
                # `mDevices[DEV_WLAN].Ptr->Control (...)`: only what was stored in that slot.
                allowed = {m for g in origin["guids"] for m, _ in self.instances.get(g, ())}
                allowed |= {p["module"] for t in origin["types"] for p in self.providers_by_type.get(t, ())}
                allowed |= {p["module"] for p in self.providers.values() if p["rootType"] in origin["types"]}
                narrowed = {f for f in impls if self.fn_info[f]["module"] in allowed}
                if narrowed:
                    impls = narrowed
                    self.stats["members.array_slot"] += 1
            if impls and self.console_modules() and self.wants_device_path(file, chain[0]):
                # The caller only takes handles that also carry a device path (#66): the splitter's aggregate
                # sits on a virtual handle without one, so it is never the object called here.
                kept = {f for f in impls if self.fn_info[f]["module"] not in self.console_modules()}
                if kept != impls:
                    impls = kept
                    self.stats["members.virtual_handle_filtered"] += 1
            if impls:
                impls = self.guid_field_guard(fid, file, call, chain, impls)
            if (impls or bound is None) and self.console_receiver(fid, module, chain, scope):
                # gST->ConOut / ConIn / StdErr (or a protocol opened on gST->Console*Handle) is the console
                # splitter's aggregate on its virtual handle: only the splitter's own functions are called here.
                splitter = {f for f in impls if self.fn_info[f]["module"] in self.console_modules()}
                if self.console_modules():
                    if not splitter:
                        # The guess never reached the splitter (#65): take the splitter's own `member` directly.
                        splitter = self.console_impls(member)
                        if splitter:
                            self.stats["members.console_splitter_direct"] += 1
                    impls, confidence = splitter, "rule" if splitter else confidence
                    self.stats["members.console_splitter"] += 1
            if not impls:
                self.unresolved(file, call["line"], f"{call['receiver']}->{member}", "member_call")
                continue
            for impl in impls:
                self.edge(fid, impl, kind, confidence, file, call["line"], self.snippet(file, call["line"]))

    def own_instance_shims(self, fid, module, file, chain, receiver, member, scope):
        """-> (functions, sure). The code linked with this caller builds its own instance and fills `member`
        itself (`Dev->Access.PciIo.GetLocation = LibGetLocation;`): a call through that object
        type (`Access->PciIo.GetLocation (...)`) goes to that function, not a generic driver's (#77).
        The receiver must reach the member through a container type (or be that very global): a bare
        `PciIo->GetLocation` the caller located could be any device's."""
        if not chain or not chain[0]:
            return set(), False
        fn = self.fn_info[fid]
        linked = self.co_linked(module)
        if getattr(self, "_all_stubs", None) is None or self._all_stubs[0] is not self.stub_fns:
            self._all_stubs = (self.stub_fns, set().union(*self.stub_fns.values()) if self.stub_fns else set())
        stubs = self._all_stubs[1]
        for k in range(len(chain)):
            path = tuple(chain[k + 1:]) + (member,)
            if k == len(chain) - 1:
                # The receiver itself: only when it is the module's own global instance.
                if chain[0] in (fn.get("vars") or {}) or not self.find_global(module, chain[0]) or len(chain) > 1:
                    continue
            t = self.chain_type(fn, file, "->".join(chain[:k + 1]))
            if not t:
                continue
            found, sure, elsewhere = set(), True, False
            for p in self.providers_by_type.get(self.struct_key(t), ()):
                f = p["paths"].get(path)
                if not f or p["hook"] or f in stubs or self.private_lib_instance(p, module):
                    continue
                if p["module"] in linked:
                    found.add(f)
                    sure = sure and p["module"] in scope
                else:
                    elsewhere = True
            if found and elsewhere and self.top_iface(self.struct_key(t)) and k < len(chain) - 1:
                # Reached through a public interface (`PciIo->Pci.Write`) that real drivers implement too:
                # the caller may hold one of theirs (a parameter, a located protocol), so a shim that some
                # linked code builds proves nothing (Round-11 F2a). Only the code's own global decides.
                continue
            if found:
                return found, sure
        return set(), False

    def builder_impls(self, fid, module, chain, member):
        """`DciEnClkReq (Access)` with `Access->AndThenOr8 (...)` inside: the callers pass an object that a
        builder they called filled (`BuildSidebandAccess (..., &Sb);  DciEnClkReq (&Sb.Access);`), and that
        builder set `.AndThenOr8 = SidebandAndThenOr8`: that function, not a same-named member of another
        structure (Round-11 F2b). Also when the object is a local of this very function."""
        if not chain or not chain[0]:
            return set()
        if not hasattr(self, "_assigns_by_fn"):
            self._assigns_by_fn = defaultdict(set)
            for afid, _, _, _, amember, impl in self.member_assigns:
                self._assigns_by_fn[(afid, amember)].add(impl)
            self._callers = defaultdict(list)
            for cfid, cfn in self.fn_info.items():
                for call in cfn.get("calls") or ():
                    self._callers[call["name"]].append((cfid, call))
            self._fids_by_name = defaultdict(list)
            for nfid, info in self.fn_info.items():
                self._fids_by_name[info.get("name")].append(nfid)
        fn = self.fn_info[fid]
        root, params = chain[0], fn.get("params") or []
        sources = []
        if root in params:
            idx = params.index(root)
            for cfid, call in self._callers.get(fn["name"], ())[:20]:
                if idx < len(call["args"]):
                    arg = CAST_PREFIX.sub("", call["args"][idx]).strip()
                    names = IDENT_RE.findall(arg)
                    if names:
                        sources.append((cfid, names[0]))
                    if len(names) >= 2 and ("->" in arg or "." in arg):
                        # `ClkReq (Handle->Acc)`: whoever stored into `->Acc` (`Handle->Acc = (T *) Acc;`)
                        # passed that object on; its builder is found from there (Round-12 A4).
                        linked = self.co_linked(self.fn_info[cfid]["module"])
                        sources.extend((sfid, src) for sfid, src in self.field_stores().get(names[-1], ())
                                       if self.fn_info[sfid]["module"] in linked)
        elif root in (fn.get("vars") or {}):
            sources.append((fid, root))
        found = set()
        for cfid, var in sources:
            ctx = self.fn_info[cfid]
            wanted = {var}
            for table in ("varAliases", "varCopies", "varAssigns"):
                src = (ctx.get(table) or {}).get(var)
                if src:
                    wanted.update(IDENT_RE.findall(CAST_PREFIX.sub("", src))[:1])
            linked = self.co_linked(ctx["module"])
            places = [(cfid, call) for call in ctx.get("calls") or ()]
            local = set(ctx.get("vars") or {}) | set(ctx.get("params") or ())
            for name in wanted - local:
                # A file-level object (`mAccess`) filled by a builder somewhere else in the same code
                # (an init function or constructor): `BuildSidebandAccess (..., &mAccess);`.
                places.extend(p for p in self.calls_with_arg(name) if self.fn_info[p[0]]["module"] in linked)
            for pfid, call in places:
                if call["name"] == fn["name"] or not any(set(IDENT_RE.findall(a)) & wanted for a in call["args"]):
                    continue
                for bfid in self._fids_by_name.get(call["name"], ()):
                    if self.fn_info[bfid]["module"] in linked:
                        found |= self._assigns_by_fn.get((bfid, member), set())
        return found

    def field_stores(self):
        """field -> [(fn id, name stored)] for `X->Field = (T *) &Name;` statements (built once)."""
        if not hasattr(self, "_field_stores"):
            self._field_stores = defaultdict(list)
            store = re.compile(r"(?:->|\.)\s*([A-Za-z_]\w*)\s*=(?!=)\s*(?:\(\s*[A-Za-z_][\w\s\*]*\)\s*)*&?\s*([A-Za-z_]\w*)\s*;")
            for sfid, info in self.fn_info.items():
                lines = self.raw_lines.get(info.get("file"), [])
                if not info.get("line") or not lines:
                    continue
                body = "\n".join(lines[info["line"] - 1:info.get("end") or info["line"]])
                if "=" not in body:
                    continue
                for m in store.finditer(body):
                    if m[2] not in ("NULL", "TRUE", "FALSE"):
                        self._field_stores[m[1]].append((sfid, m[2]))
        return self._field_stores

    def calls_with_arg(self, name):
        """[(fn id, call)] whose arguments mention `name` (built once, on first use)."""
        if not hasattr(self, "_calls_by_arg"):
            self._calls_by_arg = defaultdict(list)
            for cfid, cfn in self.fn_info.items():
                for call in cfn.get("calls") or ():
                    for ident in {i for a in call["args"] for i in IDENT_RE.findall(a)}:
                        if ident[:1].islower() or ident.startswith(("m", "g", "s")):
                            self._calls_by_arg[ident].append((cfid, call))
        return self._calls_by_arg.get(name, ())

    def co_linked(self, module):
        """The module, its libraries, and for a library: every driver linking it and their libraries."""
        cache = self.__dict__.setdefault("_co_linked", {})
        if module not in cache:
            out = {module, *self.modules[module]["libIds"]}
            rec = self.modules[module]
            if (rec["info"]["libraryClass"] if "info" in rec else not rec.get("phase")):
                for m, rec in self.modules.items():
                    if module in rec["libIds"]:
                        out |= {m, *rec["libIds"]}
            cache[module] = out
        return cache[module]

    def static_never_set(self, file, name, module=None):
        """`STATIC PROTO *gp = NULL;` (or `= 0`, or no initialiser) that nothing in the file ever sets. A
        file-level pointer without STATIC counts too when no other file of the module (or anything declaring
        it `extern`) names it."""
        cache = self.__dict__.setdefault("_static_unset", {})
        key = (file, name)
        if key not in cache:
            text = "\n".join(self.raw_lines.get(file, []))
            init = rf"\*\s*{re.escape(name)}\s*(?:=\s*(?:\(\s*VOID\s*\*\s*\)\s*)?(?:NULL|0|FALSE|\{{\s*0?\s*\}})\s*)?;"
            decl = re.search(rf"^[ \t]*(?:STATIC|static)\b[^;(=]*{init}", text, re.M)
            if not decl and module:
                plain = re.search(rf"^(?!\s)(?!extern\b|typedef\b|return\b)[A-Za-z_][\w \t]*{init}", text, re.M)
                if plain and self.private_to_file(file, name, module):
                    decl = plain
            if not decl:
                cache[key] = False
            else:
                rest = text[:decl.start()] + text[decl.end():]
                # `&gp` may be handed to something that sets it; `&gp->Member` only reads gp (#74).
                set_it = re.search(rf"(?<![\w.>]){re.escape(name)}\s*(?:\[[^\]]*\])?\s*=(?!=)|(?<!&)&(?!&)\s*\(?\s*{re.escape(name)}\b(?!\s*(?:->|\.|\[))"
                                   rf"|\(\s*VOID\s*\*\*\s*\)\s*&?\s*{re.escape(name)}\b", rest)
                cache[key] = not set_it
        return cache[key]

    def wants_device_path(self, file, var):
        """`var` is filled by HandleProtocol / OpenProtocol in a function that also asks the handle for its
        device path (`a proper GOP instance must have a device path`)."""
        cache = self.__dict__.setdefault("_wants_dp", {})
        if (file, var) not in cache:
            text = "\n".join(self.raw_lines.get(file, []))
            found = False
            for m in re.finditer(rf"(?:HandleProtocol|OpenProtocol)\s*\([^;]*?&\s*{re.escape(var)}\b", text):
                line = text.count("\n", 0, m.start()) + 1
                info = next((f for f in self.fns_in_file(file) if f["line"] <= line <= (f.get("end") or f["line"])), None)
                if info:
                    body = "\n".join(self.raw_lines[file][info["line"] - 1:info.get("end") or info["line"]])
                    if re.search(r"(?:HandleProtocol|OpenProtocol)\s*\([^;]*DevicePathProtocolGuid", body):
                        found = True
                        break
            cache[(file, var)] = found
        return cache[(file, var)]

    def fns_in_file(self, file):
        if not hasattr(self, "_file_fns"):
            self._file_fns = defaultdict(list)
            for info in self.fn_info.values():
                self._file_fns[info.get("file")].append(info)
        return self._file_fns.get(file, ())

    def guid_field_guard(self, fid, file, call, chain, impls):
        """`if (CompareGuid (&Di->Interface, &gScsiGuid) || ...) Di->Inquiry (...)`: drop candidates whose
        object initialises that field to another GUID constant (#67)."""
        fn = self.fn_info[fid]
        lines = self.raw_lines.get(file, [])[fn["line"] - 1:call["line"]]
        root = re.escape(chain[0]) if chain and chain[0] else None
        if not root:
            return impls
        wanted = defaultdict(set)
        text = "\n".join(lines)
        # Only the `if` / `else if` whose block holds the call counts: in `if (Ide || Ahci) {...} else if
        # (Scsi || Ufs) { Inquiry }` the first branch's GUIDs say nothing about the second (#75, F4).
        call_at = len(text) - len(lines[-1]) if lines else 0
        inner = None
        for m in re.finditer(r"\bif\s*\(", text):
            close = cscan.match_brace(text, m.end() - 1, "(", ")")
            brace = re.match(r"\s*\{", text[close + 1:]) if close > m.end() else None
            if not brace:
                continue
            start = close + 1 + brace.end() - 1
            end = cscan.match_brace(text, start)
            cond = text[m.end():close]
            if start < call_at and (end <= start or end > call_at) and "CompareGuid" in cond \
                    and re.search(rf"\b{root}\s*(?:->|\.)", cond):
                # The innermost enclosing `if` that tests this object's GUID: an inner `if (SubType == SD)`
                # inside `else if (CompareGuid (SdMmc))` does not reopen every other branch (Round-12 A2).
                inner = cond
        if inner is not None:
            text = inner
        guard = re.compile(rf"CompareGuid\s*\(\s*\(?\s*&?\s*\(?\s*{root}\s*(?:->|\.)\s*(\w+)\s*\)?\s*,\s*(?:\([^()]*\)\s*)?&?\s*(\w+)"
                           rf"|CompareGuid\s*\(\s*(?:\([^()]*\)\s*)?&?\s*(\w+)\s*,\s*\(?\s*&?\s*\(?\s*{root}\s*(?:->|\.)\s*(\w+)")
        for m in guard.finditer(text):
            field, guid = (m[1], m[2]) if m[1] else (m[4], m[3])
            wanted[field].add(guid_key(guid))
        if not wanted:
            return impls
        consts = getattr(self, "fn_consts", {})
        kept = set()
        for f in impls:
            own = consts.get(f, {})
            if any(field in own and guid_key(own[field]) not in keys for field, keys in wanted.items()):
                continue
            kept.add(f)
        if kept != impls:
            self.stats["members.guid_field_guard"] += 1
        return kept

    def private_to_file(self, file, name, module):
        """No other file of the module mentions `name` and no file anywhere declares it `extern`."""
        if not hasattr(self, "_module_files"):
            self._module_files = defaultdict(set)
            for info in self.fn_info.values():
                self._module_files[info.get("module")].add(info.get("file"))
        if any(name in ext for ext in getattr(self, "file_externs", {}).values()):
            return False
        word = re.compile(rf"\b{re.escape(name)}\b")
        return not any(f != file and any(word.search(l) for l in self.raw_lines.get(f, ()))
                       for f in self._module_files.get(module, ()))

    def console_modules(self):
        """Modules that set the system table's console pointers / handles (the console splitter)."""
        if not hasattr(self, "_console_modules"):
            setters = getattr(self, "console_setters", {})
            top = max(setters.values(), default=0)
            self._console_modules = {m for m, c in setters.items() if c * 2 >= top and c >= 2}
        return self._console_modules

    def console_impls(self, member):
        """The console splitter's own function for `member`: from its protocol templates
        (`{ ..., ConSplitterTextOutOutputString, ... }`) or `X->member = Fn;` in its code."""
        mods = self.console_modules()
        found = {fn for p in self.providers.values() if p["module"] in mods
                 for path, fn in p["paths"].items() if path and path[-1] == member}
        found |= {t for m, _, t, *_ in self.fp_assigns.get(member, ()) if m in mods}
        if not found and mods:
            # The splitter's private data is filled positionally (`{ Sig, NULL, { Reset, ReadKeyStroke }, ...}`),
            # which the member-name table cannot read: its function named after the member
            # (`ConSplitterTextInReadKeyStrokeEx` for ReadKeyStrokeEx) is the one (#65).
            if not hasattr(self, "_console_fns"):
                self._console_fns = [f for f, info in self.fn_info.items() if info.get("module") in mods]
            found = {f for f in self._console_fns
                     if self.fn_info[f]["name"].endswith(member) and self.fn_info[f]["name"] != member}
            if found:
                self.stats["members.console_splitter_by_name"] += 1
        return found

    def console_receiver(self, fid, module, chain, scope):
        if not chain or not getattr(self, "console_setters", None):
            return False
        text = "->".join(chain[:2])
        if CONSOLE_FROM.match(text):
            return True
        fn = self.fn_info[fid]
        copy = ((fn.get("varCopies") or {}).get(chain[0]) or "").replace(" ", "")
        if CONSOLE_FROM.match(copy):
            return True
        if any(chain[0] in self.console_vars.get(m, ()) for m in scope):
            return True
        if len(chain) >= 2 and chain[-1] in self.console_fields():
            self.stats["members.console_field"] += 1
            return True
        return False

    def class_chain(self, cls):
        """The class and all its bases, nearest first."""
        out, todo = [], [cls]
        while todo and len(out) < 30:
            c = todo.pop(0)
            if c and c not in out:
                out.append(c)
                todo.extend(self.class_bases.get(c, ()))
        return out

    def method_lookup(self, module, cls, member):
        for c in self.class_chain(cls):
            own = self.funcs[module].get(f"{c}::{member}")
            if not own:
                for lib in self.modules[module]["libIds"]:
                    own = self.funcs[lib].get(f"{c}::{member}")
                    if own:
                        break
            if own:
                return set(own)
        return set()

    def scope_methods(self, fid, name, targets):
        """Unqualified `Name(...)`: inside `CClass::Method` C++ looks in CClass and its bases first; methods
        of unrelated classes are never candidates, and a free function cannot call a method unqualified."""
        if "::" in name or not any("::" in self.fn_info[t]["name"] for t in targets):
            return targets
        caller = self.fn_info[fid]["name"]
        chain = self.class_chain(caller.rsplit("::", 1)[0]) if "::" in caller else []
        methods = [t for t in targets if "::" in self.fn_info[t]["name"]
                   and self.fn_info[t]["name"].rsplit("::", 1)[0] in chain]
        if methods:
            rank = {c: i for i, c in enumerate(chain)}
            best = min(rank[self.fn_info[t]["name"].rsplit("::", 1)[0]] for t in methods)
            return [t for t in methods if rank[self.fn_info[t]["name"].rsplit("::", 1)[0]] == best]
        return [t for t in targets if "::" not in self.fn_info[t]["name"]]

    # ---------- stage 5: dispatch order ----------
    def prune_dead_registrations(self):
        """Registrations that never run in this build:
        - the host is a library function nothing in the build calls or references (its only callers sit in
          code no module links), so it is not even linked in;
        - the registration is inside `if (...)` on a value obtained from a protocol nobody in the build
          installs (`LocateProtocol (&gMmBaseGuid, ...)` then `if (InMm) { Register (...) }`)."""
        sites = getattr(self, "reg_sites", [])
        if not sites:
            return
        refs = getattr(self, "in_refs", {})
        installed = {g for g, insts in self.instances.items() if insts}
        live = self.live_functions()
        macro_names = self.macro_idents()
        dead = []
        for fid, file, line in sites:
            info = self.fn_info.get(fid) or {}
            rec = self.modules.get(info.get("module"), {})
            live_refs = {r for r in refs.get(fid, set()) - {fid} if self.live_referrer(r)}
            if fid not in live and info.get("name") not in macro_names:
                # Nothing reachable from a module entry (or anything else that runs) calls it or takes its
                # address: the linker drops it, and its registrations never happen (#72).
                dead.append((file, line, "host_unreachable"))
                continue
            if rec.get("isLib") and not live_refs and info.get("name") not in rec["info"]["entry"] \
                    and info.get("name") not in getattr(self, "referenced_names", ()) \
                    and info.get("name") not in getattr(self, "table_index", {}) \
                    and not any(info.get("name") in t for t in getattr(self, "_table_idents", ())):
                dead.append((file, line, "host_unreachable"))
                continue
            if self.guarded_by_missing_protocol(info, file, line, installed):
                dead.append((file, line, "guard_protocol_absent"))
        for file, line, why in dead:
            self.conn.execute("DELETE FROM edges WHERE file=? AND line=? AND kind IN ('registers','notify','smi_handler')",
                              (file, line))
            self.unresolved(file, line, "registration", why)
            self.stats[f"registrations.{why}"] += 1

    def live_functions(self):
        """Functions that can run: reachable from what the firmware itself starts (module entries, library
        constructors, protocol / table / notify sources) along every name a compiled body mentions. Only
        evidence of life counts; when in doubt (assembly, an entry point not found, C++) all of it lives."""
        if getattr(self, "_live", None) is not None:
            return self._live
        fns = self.fn_info
        by_name = defaultdict(list)
        for fid, info in fns.items():
            by_name[info.get("name")].append(fid)
        linked = {lib for r in self.modules.values() for lib in r.get("libIds", ())}
        refs = getattr(self, "in_refs", {})
        out = defaultdict(set)
        roots = set()
        for dst, srcs in refs.items():
            for src in srcs:
                if src in fns:
                    out[src].add(dst)
                else:
                    roots.add(dst)        # an entry, an installed protocol, a table, a notify source
        whole = set()                     # modules whose code all counts as live
        for mid, rec in self.modules.items():
            info = rec.get("info") or {}
            sources = info.get("sources") or ()
            if any(Path(str(src)).suffix.lower() in ASM_EXT for src in sources):
                whole.add(mid)
            if rec.get("isLib"):
                if mid in linked:
                    roots.update(f for n in info.get("entry", ()) for f in by_name.get(n, ()) if fns[f]["module"] == mid)
            elif not info.get("entry") or not all(by_name.get(n) for n in info["entry"]):
                whole |= {mid, *rec.get("libIds", ())}
        names = set(getattr(self, "_table_idents", [set()])[0])
        for table in getattr(self, "globals", {}).values():
            for g in table.values():
                names.update(IDENT_RE.findall(json.dumps(g.get("init"))) if g.get("init") else ())
        for fid, info in fns.items():
            if info.get("module") in whole or "::" in (info.get("name") or "") or info.get("asm") \
                    or info.get("name") in names:
                roots.add(fid)
        live, todo = set(), list(roots)
        while todo:
            fid = todo.pop()
            if fid in live or fid not in fns:
                continue
            live.add(fid)
            todo.extend(out.get(fid, ()))
            info = fns[fid]
            for name in info.get("idents") or [c["name"] for c in info.get("calls", ())]:
                todo.extend(by_name.get(name, ()))
        self._live = live
        self.stats["functions.reachable"] = len(live)
        return live

    def macro_idents(self):
        """Names used inside `#define` bodies of the scanned files: a function called only through a macro."""
        out = set()
        for lines in getattr(self, "raw_lines", {}).values():
            joined = "\n".join(lines)
            if "define" not in joined:
                continue
            for m in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+\w+(?:\([^)]*\))?((?:[^\n]*\\\n)*[^\n]*)", joined, re.M):
                out.update(IDENT_RE.findall(m[1]))
        return out

    def live_referrer(self, src):
        """A function in a library that no module links is not a caller that keeps anything alive."""
        module = (self.fn_info.get(src) or {}).get("module")
        rec = self.modules.get(module) if module else None
        if not rec or not rec.get("isLib"):
            return True
        if not hasattr(self, "_linked_libs"):
            self._linked_libs = {lib for r in self.modules.values() for lib in r["libIds"]}
        return module in self._linked_libs

    def guarded_by_missing_protocol(self, info, file, line, installed):
        if not info.get("line"):
            return False
        lines = self.raw_lines.get(file, [])
        start = info["line"] - 1
        body = "\n".join(lines[start:info.get("end") or info["line"]])
        tainted = {var for guid, var in LOCATE_INTO.findall(body) if guid not in installed}
        if not tainted:
            return False
        # Values read through those pointers: `MmBase->InMm (MmBase, &InMm)` taints InMm.
        for var in list(tainted):
            for m in re.finditer(rf"\b{var}\s*->\s*\w+\s*\(([^;]*)\)\s*;", body):
                tainted |= set(re.findall(r"&\s*([A-Za-z_]\w*)", m[1]))
            for m in re.finditer(rf"\b([A-Za-z_]\w*)\s*=\s*{var}\s*->", body):
                tainted.add(m[1])
        offset = sum(len(l) + 1 for l in lines[start:line - 1])
        for m in re.finditer(r"\bif\s*\(", body):
            close = cscan.match_brace(body, m.end() - 1, "(", ")")
            cond = body[m.end():close]
            brace = re.match(r"\s*\{", body[close + 1:])
            end = cscan.match_brace(body, close + 1 + brace.end() - 1) if brace else body.find(";", close)
            if m.start() < offset <= end and set(re.findall(r"[A-Za-z_]\w*", cond)) & tainted \
                    and not re.search(r"EFI_ERROR|==\s*NULL|!\s*" , cond):
                return True
        return False

    def stage_dispatch(self):
        self.progress("dispatch", "整理開機順序")
        order, used = [], set()
        fdf = self.p.get("fdf")
        image = getattr(self, "image", None)
        if image:
            # The image report: the FV each module really sits in and its place there (#76).
            for mid, (index, fv) in sorted(image["place"].items(), key=lambda item: item[1][0]):
                rec = self.modules.get(mid)
                if rec and not rec["info"]["libraryClass"]:
                    used.add(mid)
                    order.append((rec, fv, "image"))
            self.stats["dispatch.image"] = len(order)
            fdf = None
        if fdf:
            by_suffix = defaultdict(list)
            for rec in self.modules.values():
                if not rec["info"]["libraryClass"]:
                    by_suffix[Path(rec["inf"]).name.lower()].append(rec)
            for fv, inf in edkparse.parse_fdf(fdf, [self.repo, *self.finder.packages_path]):
                if "$(" in inf:
                    inf = inf.rsplit(")", 1)[-1].lstrip("/")
                for rec in by_suffix.get(inf.rsplit("/", 1)[-1].lower(), []):
                    if rec["id"] not in used and ("/" + self.rel(rec["inf"]).lower()).endswith("/" + inf.lower().lstrip("/")):
                        used.add(rec["id"])
                        order.append((rec, fv, "fdf"))
        rank = {p: i for i, p in enumerate(sources.PHASES)}
        rest = sorted((r for r in self.modules.values() if not r["info"]["libraryClass"] and r["id"] not in used),
                      key=lambda r: (rank.get(r["phase"], 9), r["info"]["name"].lower()))
        order.extend((r, "", "name") for r in rest)
        order.sort(key=lambda item: rank.get(item[0]["phase"], 9))  # stable: keeps FDF order within a phase
        for seq, (rec, fv, source) in enumerate(order, 1):
            self.conn.execute("INSERT INTO dispatch VALUES(?,?,?,?,?)", (seq, rec["phase"], fv, rec["id"], source))
        saved = read_json(self.out.parent / "bootlog.json", {}) or {}
        if saved.get("order"):
            from code_flow import bootlog
            self.stats["dispatch.bootlog"] = bootlog.apply_order(self.conn, saved["order"])
