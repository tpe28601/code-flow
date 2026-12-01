"""Small, tolerant parsers for EDK2 metadata files: INF, DEC, FDF and generated Makefiles."""

from pathlib import Path
import re

from code_flow.paths import read_text

MACRO = re.compile(r"\$\((\w+)\)")


def _lines(text):
    """Yield (line_no, line) with comments removed and DEFINE macros expanded."""
    macros = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        match = re.match(r"(?i)DEFINE\s+(\w+)\s*=\s*(.*)$", line)
        if match:
            macros[match[1]] = match[2].strip()
            continue
        line = MACRO.sub(lambda m: macros.get(m[1], m[0]), line)
        yield number, line


def sections(text):
    """Return {section_lower: [(line_no, line), ...]}; `[Sources.X64, Sources.IA32]` -> both."""
    result, current = {}, []
    for number, line in _lines(text):
        if line.startswith("[") and line.endswith("]"):
            current = []
            for part in line[1:-1].split(","):
                key = part.strip().lower()
                result.setdefault(key, [])
                current.append(key)
            continue
        for key in current:
            result[key].append((number, line))
    return result


def _section_items(secs, base, arch=None):
    items = []
    for key, rows in secs.items():
        name, _, suffix = key.partition(".")
        if name != base:
            continue
        if suffix and arch and not suffix.startswith(arch.lower()) and not suffix.startswith("common"):
            continue
        items.extend(rows)
    return items


def parse_inf(path, arch=None, families=None):
    path = Path(path)
    secs = sections(read_text(path))
    defines, entries = {}, []
    for _, line in secs.get("defines", []):
        if "=" in line:
            key, _, value = line.partition("=")
            key, value = key.strip().upper(), value.strip()
            defines.setdefault(key, value)
            if key in ("ENTRY_POINT", "CONSTRUCTOR") and value:
                entries.append(value)

    def names(base):
        out = []
        for number, line in _section_items(secs, base, arch):
            token = re.split(r"[\s|]+", line, maxsplit=1)[0]
            if token:
                out.append((token, number, line))
        return out

    sources, skipped = [], []
    for token, _, line in names("sources"):
        # `IoLibMsc.c | MSFT`: built only by that toolchain family.
        family = line.split("|", 1)[1].split("|")[0].strip().upper() if "|" in line else ""
        if family and families and family not in families:
            skipped.append(token)
            continue
        sources.append((path.parent / token).resolve() if not Path(token).is_absolute() else Path(token))
    depex = " ".join(line for _, line in _section_items(secs, "depex", arch))
    library_class = defines.get("LIBRARY_CLASS", "")
    return {
        "inf": str(path.resolve()),
        "name": defines.get("BASE_NAME", path.stem),
        "guid": defines.get("FILE_GUID", "").upper(),
        "type": defines.get("MODULE_TYPE", "").upper(),
        "entry": entries,
        "libraryClass": [c.strip() for c in library_class.split("|")[0].split(",") if c.strip()] if library_class else [],
        "sources": sources,
        "skippedSources": skipped,
        "binaries": [line.strip() for _, line in _section_items(secs, "binaries", arch)],
        "packages": [t for t, _, _ in names("packages")],
        "libraryClasses": [t for t, _, _ in names("libraryclasses")],
        "protocols": [(t, n, l) for t, n, l in names("protocols")],
        "ppis": [(t, n, l) for t, n, l in names("ppis")],
        "guids": [(t, n, l) for t, n, l in names("guids")],
        "pcds": [t for t, _, _ in names("pcd") + names("fixedpcd") + names("featurepcd")
                 + names("patchpcd") + names("dynamicpcd") + names("dynamicexpcd")],
        "depex": depex,
        "depexGuids": re.findall(r"\b(g\w+Guid)\b", depex),
    }


GUID_VALUE = re.compile(r"(g\w+)\s*=\s*\{\s*(0x[0-9a-fA-F]+)\s*,\s*(0x[0-9a-fA-F]+)\s*,\s*(0x[0-9a-fA-F]+)")


def parse_dec(path):
    path = Path(path)
    secs = sections(read_text(path))
    includes = []
    for key, rows in secs.items():
        if key.split(".")[0] == "includes":
            includes.extend((path.parent / line.split("|")[0].strip()).resolve() for _, line in rows)
    guids = {}
    for key, rows in secs.items():
        kind = key.split(".")[0]
        if kind in ("guids", "protocols", "ppis"):
            for _, line in rows:
                match = GUID_VALUE.match(line)
                if match:
                    a, b, c = (int(x, 16) for x in match.groups()[1:])
                    guids[match[1]] = {"kind": kind.rstrip("s"), "value": f"{a:08X}-{b:04X}-{c:04X}"}
    return {"dec": str(path.resolve()), "includes": includes, "guids": guids}


def parse_fdf(path, roots=(), _seen=None):
    """Return [(fv_name, inf_path_text)] in file order, following !include.

    `roots` are extra folders to resolve !include against (repo root, PACKAGES_PATH entries).
    """
    roots = [roots] if isinstance(roots, (str, Path)) else list(roots or ())
    path = Path(path)
    _seen = _seen if _seen is not None else set()
    if path.resolve() in _seen or not path.is_file():
        return []
    _seen.add(path.resolve())
    out, fv = [], None
    for _, line in _lines(read_text(path)):
        include = re.match(r"(?i)!include\s+(.+)$", line)
        if include:
            target = include[1].strip().strip('"')
            if "$(" in target:  # unresolved macro: try the part after the last macro
                target = target.rsplit(")", 1)[-1].lstrip("/\\")
            for base in (path.parent, *map(Path, roots)):
                if (base / target).is_file():
                    out.extend((fv, inf) if f is None else (f, inf)
                               for f, inf in parse_fdf(base / target, roots, _seen))
                    break
            continue
        section = re.match(r"\[\s*FV\.([\w-]+)\s*\]", line, re.I)
        if section:
            fv = section[1].upper()
            continue
        if line.startswith("["):
            fv = None if not re.match(r"\[\s*FV\.", line, re.I) else fv
            continue
        inf = re.match(r"(?i)INF\s+(?:[\w.]+\s*=\s*\S+\s+)*(\S+\.inf)\b", line)
        if inf and fv:
            out.append((fv, inf[1].replace("\\", "/")))
    return out


def expand(value, macros, depth=0):
    """Expand `$(NAME)` from `macros`; unknown names are left as they are."""
    if depth > 8 or "$(" not in value:
        return value
    return MACRO.sub(lambda m: expand(macros[m[1]], macros, depth + 1) if m[1] in macros else m[0], value)


def parse_dsc_defines(path, roots=(), macros=None, _seen=None):
    """Collect DSC macros: `DEFINE X = Y` anywhere and `X = Y` in [Defines], following !include.

    `macros` holds values known before the file (environment, user defines); they are not overridden,
    the same way `build -D` wins over the DSC.
    """
    roots = [roots] if isinstance(roots, (str, Path)) else list(roots or ())
    macros = dict(macros or {})
    fixed = set(macros)
    path = Path(path)
    _seen = _seen if _seen is not None else set()
    if not path.is_file() or path.resolve() in _seen:
        return macros
    _seen.add(path.resolve())
    section = ""
    for raw in read_text(path).splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].split(".")[0].strip().lower()
            continue
        include = re.match(r"(?i)!include\s+(.+)$", line)
        if include:
            target = expand(include[1].strip().strip('"'), macros)
            for base in (path.parent, *map(Path, roots)):
                if "$(" not in target and (base / target).is_file():
                    for key, value in parse_dsc_defines(base / target, roots, macros, _seen).items():
                        if key not in fixed:
                            macros[key] = value
                    break
            continue
        match = re.match(r"(?i)(?:DEFINE\s+)?(\w+)\s*=\s*(.*)$", line)
        if match and (line.upper().startswith("DEFINE") or section == "defines"):
            if match[1] not in fixed:
                macros[match[1]] = expand(match[2].strip(), macros)
    return macros


def parse_makefile(path):
    """Read `NAME = value` assignments (with `\\` continuations) from an EDK2 generated Makefile."""
    values, key, buf = {}, None, []
    for raw in read_text(path).splitlines():
        line = raw.rstrip()
        if key is None:
            match = re.match(r"^([A-Za-z_][\w]*)\s*=\s*(.*)$", line)
            if not match:
                continue
            key, rest = match[1], match[2]
        else:
            rest = line.strip()
        cont = rest.endswith("\\")
        buf.append(rest[:-1].strip() if cont else rest.strip())
        if not cont:
            values.setdefault(key, " ".join(x for x in buf if x))
            key, buf = None, []
    return values
