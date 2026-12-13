"""Map the lines of a BIOS serial (DEBUG) log back to the code that printed them.

Each string literal the indexer saw inside a function becomes a pattern: the literal text stays, the
format specifiers (%a %r %x %d ...) become wildcards. A log line is matched against the patterns whose
rarest word it contains, and the best match (most literal text) wins. When one format string exists in
several functions, the module that is being loaded at that point of the log decides (`Loading driver
X.efi`), then the boot phase, then a function name printed on the line (`%a` with __FUNCTION__).

Also recognised:
  Loading PEIM / driver ... X.efi   -> the module node (and the new "current module")
  ASSERT [Module] path\\File.c(123): expr -> the function containing that line
"""

import os
import re
import threading
from collections import defaultdict

from code_flow import bootlog

SPEC = re.compile(r"%%|%[-+ 0#,]*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:ll|l|L|h|I64)?([a-zA-Z])")
WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")
ESCAPES = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "'": "'", "\\": "\\", "0": ""}
ASSERT_AT = re.compile(r"ASSERT\s*(?:\[([\w.-]+)\])?\s*([^\s()][^()]*?)\((\d+)\)\s*:?\s*(.*)")
PHASE_HINT = (("DXE IPL Entry", "DXE"), ("Loading driver", "DXE"), ("Loading PEIM", "PEI"),
              ("Loading SMM driver", "SMM"), ("Loading MM driver", "SMM"), ("[Bds]", "BDS"),
              ("BdsEntry", "BDS"))
MIN_LITERAL = 6          # literal characters a pattern needs before it may claim a line
MAX_CANDIDATES = 5
MAX_LINES = 300000     # per request: the page and analyze_log send a long log in pieces
MAX_MATCH_CHARS = 1000   # a line longer than this (a hex dump) is matched on its start only
MEMO_SIZE = 50000

_cache = {}
_cache_lock = threading.Lock()


def unescape(text):
    return re.sub(r"\\(.)", lambda m: ESCAPES.get(m[1], m[1]), text)


def to_pattern(text):
    """Format string -> (regex source, literal character count, words) or None when too generic."""
    text = unescape(text).strip()
    parts, literal, words, pos = [], 0, [], 0
    for match in SPEC.finditer(text):
        chunk = text[pos:match.start()]
        parts.append(literal_regex(chunk))
        literal += len(re.sub(r"\s", "", chunk))
        words += WORD.findall(chunk)
        if match[0] == "%%":
            parts.append("%")
        else:
            kind = (match[1] or "").lower()
            parts.append(r"\s*-?\d+" if kind in "diu" else r"\s*(?:0x)?[0-9A-Fa-f]+" if kind in "xp" else r".*?")
        pos = match.end()
    chunk = text[pos:]
    parts.append(literal_regex(chunk))
    literal += len(re.sub(r"\s", "", chunk))
    words += WORD.findall(chunk)
    if literal < MIN_LITERAL or not words:
        return None
    # Every whitespace-free piece of literal text must be in the line: cheap substring tests that skip
    # most regex searches (a long log runs ~25 candidate formats per line otherwise).
    pieces = sorted({p.lower() for chunk in SPEC.sub("\0", text).split("\0") for p in chunk.split() if len(p) > 1},
                    key=len, reverse=True)
    return "".join(parts), literal, [w.lower() for w in words], tuple(pieces)


def literal_regex(chunk):
    out = []
    for piece in re.split(r"(\s+)", chunk):
        if not piece:
            continue
        out.append(r"\s*" if piece.isspace() else re.escape(piece))
    return "".join(out)


class Matcher:
    """Everything needed to map log lines, built once per flow.db (about a second on a large platform)."""

    def __init__(self, conn):
        self.formats = {}        # pattern source -> {"literal", "sites": [(node, file, line, module, phase, name)]}
        self.index = defaultdict(list)
        self.compiled = {}
        self.modules = defaultdict(list)   # name / output / guid (lower) -> module ids (PEI and DXE copies)
        self.module_phase = {}
        self.functions = defaultdict(list)   # basename (lower) -> [(file, start, end, id)]
        for row in conn.execute("SELECT id, name, phase, attrs FROM nodes WHERE kind = 'module'"):
            self.module_phase[row[0]] = row[2] or ""
            keys = [row[1]]
            attrs = row[3] or ""
            for key in re.findall(r'"(?:output|guid)": "([^"]+)"', attrs):
                keys.append(key.rsplit(".", 1)[0] if key.lower().endswith(".efi") else key)
            for key in keys:
                if row[0] not in self.modules[key.lower()]:
                    self.modules[key.lower()].append(row[0])
        rows = conn.execute(
            "SELECT s.text, s.node, s.file, s.line, n.module, n.phase, n.name FROM strings s "
            "JOIN nodes n ON n.id = s.node WHERE n.kind = 'function'").fetchall()
        freq = defaultdict(int)
        for row in rows:
            built = to_pattern(row[0])
            if not built:
                continue
            source, literal, words, probe = built
            entry = self.formats.get(source)
            if entry is None:
                entry = self.formats[source] = {"literal": literal, "words": words, "probe": probe, "sites": []}
                for word in set(words):
                    freq[word] += 1
            entry["sites"].append((row[1], row[2], row[3], row[4] or "", row[5] or "", row[6]))
        for source, entry in self.formats.items():
            key = min(set(entry.pop("words")), key=lambda w: (freq[w], -len(w)))
            self.index[key].append(source)
        for row in conn.execute("SELECT id, file, line_start, line_end FROM nodes WHERE kind = 'function' "
                                "AND file != '' AND line_start IS NOT NULL"):
            base = os.path.basename(row[1].replace("\\", "/")).lower()
            self.functions[base].append((row[1].replace("\\", "/").lower(), row[2], row[3] or row[2], row[0]))

    def regex(self, source):
        found = self.compiled.get(source)
        if found is None:
            found = self.compiled[source] = re.compile(source, re.I)
        return found

    def module_for(self, key, phase="", seen=()):
        key = key.lower()
        found = self.modules.get(key) or self.modules.get(key.rsplit(".", 1)[0]) or []
        if len(found) > 1:
            # Same image name in two phases (a PEIM and a DXE driver): the load line says which one.
            fitting = [m for m in found if self.module_phase.get(m) == phase] or found
            fresh = [m for m in fitting if m not in seen]
            return (fresh or fitting)[0]
        return found[0] if found else None

    def assert_site(self, path, line):
        path = path.strip().replace("\\", "/").lower()
        best, best_len = None, -1
        for file, start, end, fid in self.functions.get(os.path.basename(path), ()):
            if start <= line <= end:
                common = 0
                for a, b in zip(reversed(file), reversed(path)):
                    if a != b:
                        break
                    common += 1
                if common > best_len:
                    best, best_len = fid, common
        return best

    def match_line(self, text, module, phase):
        words = set(w.lower() for w in WORD.findall(text))
        lower, found = text.lower(), {}
        for word in words:
            for source in self.index.get(word, ()):
                if source in found or not all(p in lower for p in self.formats[source]["probe"]):
                    continue
                if self.regex(source).search(text):
                    found[source] = self.formats[source]["literal"]
        if not found:
            return None
        # Keep the formats that explain at least half as much text as the best one: a shorter format printed
        # by the module that is running beats a longer one from somewhere else.
        best = max(found.values())
        sites = [(literal, site) for source, literal in found.items() if literal * 2 >= best
                 for site in self.formats[source]["sites"]]

        def rank(item):
            literal, (node, _, _, mod, ph, name) = item
            return (0 if module and mod == module else 1, 0 if name.lower() in words else 1, -literal,
                    0 if phase and ph == phase else 1, node)
        sites.sort(key=rank)
        # One function can print the same text from two places: list each function once (its best site).
        unique, seen = [], set()
        for item in sites:
            if item[1][0] not in seen:
                seen.add(item[1][0])
                unique.append(item)
        top = rank(unique[0])[:4]
        tied = [site for item, site in ((i, i[1]) for i in unique) if rank(item)[:4] == top]
        return unique[0][1], tied, [site for _, site in unique]


def matcher_for(conn, db_file):
    try:
        stamp = os.stat(db_file).st_mtime_ns
    except OSError:
        stamp = 0
    key = (str(db_file), stamp)
    with _cache_lock:
        found = _cache.get(key)
        if found is None:
            found = Matcher(conn)
            _cache.clear()      # one platform at a time keeps memory bounded
            _cache[key] = found
        return found


def map_lines(matcher, lines, first=1, state=None):
    """-> (list of dicts for the lines that point somewhere, state). `first` is the number of lines[0] and
    `state` the running module / phase a previous chunk ended with, so a long log can go in pieces."""
    state = state or {}
    out, module, phase = [], state.get("module", ""), state.get("phase", "")
    seen = set(state.get("seen") or ())
    # The boot this line belongs to: a PEIM after a DXE driver, or one loaded twice, is a new boot, and the
    # running module of the last boot must not decide the next boot's early lines (0.6.0).
    in_dxe = bool(state.get("dxe"))
    peims = set(state.get("peims") or ())
    memo = {}
    for number, raw in enumerate(lines, first):
        if number - first >= MAX_LINES:
            break
        text = raw.rstrip("\r\n")
        if not text.strip():
            continue
        if len(text) > MAX_MATCH_CHARS:
            text = text[:MAX_MATCH_CHARS]
        for hint, value in PHASE_HINT:
            if hint in text:
                phase = value
                break
        load = "loading" in text.lower() and (bootlog.NAME.search(text) or bootlog.GUID.search(text))
        if load:
            word = load[1].lower()
            if word == "peim":
                key = load[2].lower()
                if in_dxe or key in peims:
                    module, phase, seen, peims, in_dxe = "", "PEI", set(), set(), False
                peims.add(key)
            elif word == "driver":
                in_dxe = True
            mid = matcher.module_for(load[2], "PEI" if word == "peim" else "SMM" if "mm" in word else "DXE", seen)
            if mid:
                seen.add(mid)
                module = mid
                phase = matcher.module_phase.get(mid) or phase
                out.append({"n": number, "kind": "load", "id": mid, "module": mid, "phase": phase})
                continue
        found = "ASSERT" in text and ASSERT_AT.search(text)
        if found:
            fid = matcher.assert_site(found[2], int(found[3]))
            if fid:
                out.append({"n": number, "kind": "assert", "id": fid, "module": module, "phase": phase,
                            "line": int(found[3]), "expr": found[4].strip()[:200]})
                continue
        # Real logs repeat lines (polling, per-core output): the same text in the same context maps the same.
        key = (text, module, phase)
        if key in memo:
            hit = memo[key]
        else:
            hit = matcher.match_line(text, module, phase)
            if len(memo) < MEMO_SIZE:
                memo[key] = hit
        if hit:
            site, tied, ranked = hit
            item = {"n": number, "kind": "string", "id": site[0], "module": module, "phase": phase, "line": site[2]}
            if len(ranked) > 1:
                # sure = the first choice is the only one that fits the running module equally well
                item["sure"] = len(tied) == 1 and (not module or site[3] == module)
                item["candidates"] = [{"id": s[0], "line": s[2]} for s in ranked[1:MAX_CANDIDATES + 1]]
                item["more"] = max(0, len(ranked) - 1 - MAX_CANDIDATES)
            else:
                item["sure"] = True
            out.append(item)
    return out, {"module": module, "phase": phase, "seen": sorted(seen), "dxe": in_dxe, "peims": sorted(peims)}
