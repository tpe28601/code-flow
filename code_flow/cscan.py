"""Lightweight C scanner for EDK2 sources (standard library only).

It is not a compiler. It blanks comments, strings and preprocessor lines (keeping
line numbers), drops `#if 0` blocks, then finds at file scope:
  - function definitions (name, line range, body)
  - initialised globals (`TYPE mVar[] = { ... };`) with a nested element list
  - struct typedefs (member names in order, for function-pointer tables)
and inside each function body: plain calls, member calls (`X->Y(...)`) with their
argument text, and member assignments (`X->Y = Func;`).
"""

from bisect import bisect_right
from collections import defaultdict
import re
import sys
import warnings

KEYWORDS = {
    "if", "for", "while", "switch", "return", "sizeof", "do", "else", "case", "goto",
    "typeof", "__typeof__", "defined", "_Static_assert", "__declspec", "__attribute__",
    "offsetof", "OFFSET_OF", "VA_ARG", "VA_START", "VA_END", "_Pragma", "__asm__", "asm",
}
IDENT = r"[A-Za-z_]\w*"
CALL = re.compile(rf"({IDENT})\s*\(")
IDX = r"(?:\s*\[[^\[\]]*\])*"
MEMBER_CALL = re.compile(rf"((?:{IDENT}{IDX}|\)){IDX}(?:\s*(?:->|\.)\s*{IDENT}{IDX})*)\s*(->|\.)\s*({IDENT})\s*\($")
ASSIGN = re.compile(rf"({IDENT}(?:\s*(?:\[[^\]]*\]|->|\.)\s*{IDENT})*)\s*(?:->|\.)\s*({IDENT})\s*=\s*\(?\s*(?:\w+\s*\)\s*)?&?\s*({IDENT})\s*;")
# `X->Field = &Var.Sub;` / `X.Field = (T *) Var;`: which object a pointer field refers to
PTR_ASSIGN = re.compile(rf"({IDENT}{IDX}(?:\s*(?:->|\.)\s*{IDENT}{IDX})*)\s*(?:->|\.)\s*({IDENT})\s*=\s*"
                        rf"(?:\(\s*{IDENT}[\s*]*\)\s*)?&?\s*({IDENT}(?:\s*\[[^\]]*\])*(?:\s*(?:->|\.)\s*{IDENT}(?:\s*\[[^\]]*\])*)*)\s*;")
# `Ctrl->CfgAccess = MakeAccess (...);`: a field set to what a function returns
FIELD_CALL_ASSIGN = re.compile(rf"(?:->|\.)\s*({IDENT})\s*=\s*(?:\(\s*{IDENT}[\s*]*\)\s*)?({IDENT})\s*\(")
# `Reader = MakeReader (...)`: the function that produced a local object
CALL_ASSIGN = re.compile(rf"(?<![\w.>])({IDENT})\s*=\s*(?:\(\s*{IDENT}[\s*]*\)\s*)?({IDENT})\s*\(")
CHAIN = rf"{IDENT}(?:\s*(?:\[[^\]]*\]|->|\.)\s*{IDENT})*"
# `R = Obj->Reader (...)`: an object handed out by a member function
MEMBER_CALL_ASSIGN = re.compile(rf"(?<![\w.>])({IDENT})\s*=\s*(?:\(\s*{IDENT}[\s*]*\)\s*)?({IDENT}(?:\s*(?:->|\.)\s*{IDENT})+)\s*\(")
# `Access = &Sb.Access;` / `Access = (T *) Private;`: a local pointer set to an object
VAR_ASSIGN = re.compile(rf"(?<![\w.>])({IDENT})\s*=\s*(?:\(\s*{IDENT}[\s*]*\)\s*)?&\s*({CHAIN})\s*;")
# `Access = Controller->CfgAccess;`: a local pointer copied from a field
VAR_COPY = re.compile(rf"(?<![\w.>*])({IDENT})\s*=\s*(?:\(\s*{IDENT}[\s*]*\)\s*)?({IDENT}(?:\s*(?:->|\.)\s*{IDENT})+)\s*;")
# `LocalReader = Reader;` / `Ctx = (T *) Context;`: a local that is just another name for a variable
VAR_ALIAS = re.compile(rf"(?<![\w.>*\]])({IDENT})\s*=\s*(?:\(\s*{IDENT}[\s*]*\)\s*)?({IDENT})\s*;")
# `return &Context->Reader;`
RETURN_OBJ = re.compile(rf"\breturn\s*\(?\s*(?:\(\s*{IDENT}[\s*]*\)\s*)?&\s*({CHAIN})")
# `Name (...)`, `Class::Method (...)`, `Class::~Class (...) const`; one level of nested parens in the list.
FUNC_HEAD = re.compile(rf"((?:{IDENT}\s*::\s*)*~?\s*{IDENT})\s*\((?:[^()]|\([^()]*\))*\)"
                       r"(?:\s*(?:const|override|final|noexcept|throw\s*\(\s*\)))*\s*$", re.S)
CTOR_INIT = re.compile(r"\)\s*:(?!:)")
# `TYPE *Name` / `TYPE Name` in a parameter list or declaration: the receiver type of `Name->Member(...)`.
DECL = re.compile(rf"\b({IDENT})\s*(?:\*[\s*]*|\s+)({IDENT})\s*(?=[;,=)\[])")
NOT_TYPE = {"return", "else", "case", "goto", "sizeof", "IN", "OUT", "OPTIONAL", "CONST", "const", "EFIAPI",
            "STATIC", "static", "VOLATILE", "volatile", "struct", "union", "enum", "unsigned", "signed",
            "new", "delete", "throw", "typedef", "extern", "register", "auto"}
OPEN_SCOPE = re.compile(rf'(?:\bextern\s*"\s*|\bnamespace(?:\s+{IDENT})?\s*|\b(?:class)\s+({IDENT})(?:\s+final)?(?:\s*:[^;{{}}]*)?)$')
FP_MEMBER = re.compile(rf"\(\s*(?:EFIAPI\s*)?\*\s*({IDENT})\s*\)")


TOKENS = re.compile(
    r"^[ \t]*#(?:\\\r?\n|[^\n])*"          # preprocessor line (with continuations)
    r"|//[^\n]*"                            # line comment
    r"|/\*.*?(?:\*/|\Z)"                    # block comment
    r'|"(?:\\.|[^"\\\n])*"?'                # string literal
    r"|'(?:\\.|[^'\\\n])*'?",               # char literal
    re.M | re.S)
NOT_NEWLINE = re.compile(r"[^\n]")


def clean(text, strings=None):
    """Blank comments, string/char literals and preprocessor lines; keep newlines and offsets.

    When `strings` is a list, double-quoted literals (4+ chars) are appended as (offset, text).
    """
    def repl(match):
        token = match.group(0)
        head = token.lstrip(" \t")[:1]
        if head == '"' or head == "'":
            body = token[1:-1] if len(token) > 1 and token[-1] == head else token[1:]
            if strings is not None and head == '"' and len(body) >= 4:
                strings.append((match.start(), body))
            return head + NOT_NEWLINE.sub(" ", token[1:])
        return NOT_NEWLINE.sub(" ", token)
    return TOKENS.sub(repl, text)


CAST = re.compile(r"\(\s*(?:BOOLEAN|UINT8|UINT16|UINT32|UINT64|UINTN|INT8|INT16|INT32|INT64|INTN|int|unsigned)\s*\)")
PCD_CALL = re.compile(r"\b(?:FixedPcdGet(?:Bool|8|16|32|64)|PcdGet(?:Bool|8|16|32|64)|FeaturePcdGet|PatchPcdGet(?:Bool|8|16|32|64))"
                      r"\s*\(\s*(\w+)\s*\)")
DEFINED = re.compile(r"\bdefined\s*(?:\(\s*(\w+)\s*\)|\s+(\w+))")
SAFE_EXPR = re.compile(r"^[\d\s()<>=!&|+\-*/%]*$")


def safe_eval(expr):
    """eval of a digits-and-operators expression, without SyntaxWarnings (`1 (2)` from a macro used as a call)."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return eval(compile(expr.strip(), "<cond>", "eval"), {"__builtins__": {}}, {})


def split_top(expr, op):
    """`A || (B && C) || D` -> ['A', '(B && C)', 'D'] (only outside parentheses)."""
    parts, depth, last, k = [], 0, 0, 0
    while k < len(expr):
        c = expr[k]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif depth == 0 and expr.startswith(op, k):
            parts.append(expr[last:k])
            k += len(op)
            last = k
            continue
        k += 1
    parts.append(expr[last:])
    return parts


def strip_parens(expr):
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")") and match_brace(expr, 0, "(", ")") == len(expr) - 1:
        expr = expr[1:-1].strip()
    return expr


def evaluate(cond, known, depth=0):
    """Value of a #if / #elif condition when every name it needs is known, else None.
    `known` maps macro -> number (absent = unknown); FixedPcdGet*(X) reads known['pcd'][X].
    `A || B` is true when one side is (the other may stay unknown), `A && B` false when one side is."""
    if not known:
        return None
    expr = re.sub(r"/\*.*?\*/", " ", cond).split("//", 1)[0].strip()
    if depth < 8:
        body = strip_parens(expr)
        for op, short in (("||", True), ("&&", False)):
            parts = split_top(body, op)
            if len(parts) > 1:
                values = [evaluate(p, known, depth + 1) for p in parts]
                if short in values:
                    return short
                if None in values:
                    return None
                return not short
    undefined = known.get("undefined", ())

    def is_defined(m):
        name = m[1] or m[2]
        if (name in known and name not in ("pcd", "undefined", "defined")) or name in known.get("defined", ()):
            return " 1 "
        if name in undefined:
            return " 0 "
        answer = known["lookup"](name) if known.get("lookup") else None
        if answer:
            return " 0 " if answer[0] == "undefined" else " 1 "
        raise LookupError(name)

    def pcd(m):
        value = known.get("pcd", {}).get(m[1])
        if value is None:
            raise LookupError(m[1])
        return f" {value} "

    try:
        expr = DEFINED.sub(is_defined, expr)
        expr = PCD_CALL.sub(pcd, expr)
    except LookupError:
        return None
    expr = CAST.sub(" ", expr)
    expr = re.sub(r"\b(0[xX][0-9A-Fa-f]+|\d+)[uUlL]+\b", r"\1", expr)
    expr = re.sub(r"\bTRUE\b", "1", re.sub(r"\bFALSE\b", "0", expr))

    def name(m):
        value = known.get(m[0])
        if value is None and known.get("lookup") and m[0] not in ("and", "or", "not"):
            answer = known["lookup"](m[0])
            if answer and answer[0] == "undefined":
                return "0"   # the preprocessor reads an undefined name as 0
            value = answer[1] if answer and answer[0] == "value" else None
        if value is None or m[0] in ("pcd", "undefined", "defined", "lookup") or isinstance(value, (set, dict)) \
                or callable(value):
            raise LookupError(m[0])
        return str(int(value))
    try:
        expr = re.sub(r"\b0[xX][0-9A-Fa-f]+\b", lambda m: str(int(m[0], 16)), expr)
        expr = re.sub(r"\b[A-Za-z_]\w*\b", name, expr)
    except LookupError:
        return None
    if not SAFE_EXPR.match(expr):
        return None
    expr = expr.replace("&&", " and ").replace("||", " or ")
    expr = re.sub(r"!(?!=)", " not ", expr)
    try:
        return bool(safe_eval(expr))  # only digits, operators and and/or/not remain
    except Exception:
        return None


def expand_macros(expr, known, depth=0):
    """Replace object-like macros by their text (`IS_PROFILE_ENABLED` -> `((PcdGet8 (PcdMask) & BIT1) != 0)`)."""
    raw_of = known.get("raw") if known else None
    if not raw_of or depth > 4:
        return expr

    def rep(m):
        raw = raw_of(m[0])
        return f"({expand_macros(raw, known, depth + 1)})" if raw else m[0]
    return re.sub(r"\b[A-Za-z_]\w*\b", rep, expr)


GUARD_IF = re.compile(r"\bif\s*\(")
GUARD_RETURN = re.compile(r"\s*(?:\{\s*)?return\b[^;{}]*;\s*(\}\s*)?")


def dead_after_guard(body, body_start, known):
    """Offset after which the function never runs: a top-level `if (COND) return ...;` whose COND is
    always true here (`if (!IS_PROFILE_ENABLED) return;` with the PCD built as 0). None if there is none."""
    if not known or "return" not in body:
        return None
    depth, last, skip_to = 0, 0, -1
    for m in re.finditer(r"(?<![\w])if\s*\(", body):
        if m.start() < skip_to:
            continue
        seg = body[last:m.start()]
        depth += seg.count("{") - seg.count("}")
        last = m.start()
        if depth != 1:
            continue
        close = match_brace(body, m.end() - 1, "(", ")")
        skip_to = close
        ret = GUARD_RETURN.match(body, close + 1)
        if ret and not re.match(r"\s*else\b", body[ret.end():]):
            if evaluate(expand_macros(body[m.end():close], known), known) is True:
                return body_start + ret.end()
    return None


def drop_if0(text, cleaned, known=None, undecided=None):
    """Blank branches the preprocessor would drop: `#if 0`, the `#else` of `#if 1`, and any branch whose
    condition is decidable from `known` (MDE_CPU_* for the module's arch, FixedAtBuild PCD values)."""
    out = list(cleaned)
    offsets, pos = [], 0
    for line in text.splitlines(keepends=True):
        offsets.append((pos, line))
        pos += len(line)
    stack = []  # [state, dead_now] ; state: "taken" (a branch was live), "open" (still looking), "unknown"
    first = True
    continued = 0   # lines still belonging to a `#if A || \` directive
    for number, (start, line) in enumerate(offsets, 1):
        stripped = line.strip()
        if continued:
            continued -= 1
            continue
        directive = re.match(r"#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)", stripped)
        if directive and stripped.endswith("\\"):
            # `#if defined(A) || \` + `    defined(B)`: one condition over several lines (#50).
            joined, k = stripped, number
            while joined.endswith("\\") and k < len(offsets):
                joined = joined[:-1] + " " + offsets[k][1].strip()
                k += 1
            continued = k - number
            directive = re.match(r"#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)", joined)
        if directive:
            kind, rest = directive[1], directive[2].strip()
            if kind in ("if", "ifdef", "ifndef", "elif"):
                if kind == "ifdef":
                    value = evaluate(f"defined({rest.split()[0]})", known) if rest else None
                elif kind == "ifndef":
                    value = evaluate(f"!defined({rest.split()[0]})", known) if rest else None
                else:
                    head = rest.split("//")[0].strip()
                    value = False if re.fullmatch(r"0+", head or "x") else True if re.fullmatch(r"1", head or "x") \
                        else evaluate(rest, known)
                if kind == "elif" and stack:
                    top = stack[-1]
                    if top[0] == "taken":
                        top[1] = True
                    elif top[0] == "unknown":
                        top[1] = False if value is not False else True
                    else:
                        top[0] = "taken" if value else "unknown" if value is None else "open"
                        top[1] = value is False
                elif kind != "elif":
                    stack.append(["taken" if value else "unknown" if value is None else "open", value is False,
                                  first and kind == "ifndef"])   # third: the file's include guard
                first = False
            elif kind == "else" and stack:
                top = stack[-1]
                top[1] = top[0] == "taken"
                top[0] = "taken" if top[0] == "open" else top[0]
            elif kind == "endif" and stack:
                stack.pop()
            continue
        if undecided is not None and stripped and any(e[0] == "unknown" and not (len(e) > 2 and e[2]) for e in stack) \
                and not any(e[1] for e in stack):
            undecided.add(number)   # live only if a condition we could not evaluate holds
        if any(e[1] for e in stack):
            for k in range(start, start + len(line)):
                if out[k] != "\n":
                    out[k] = " "
    keep_one_branch(offsets, out)
    return "".join(out)


def keep_one_branch(offsets, out):
    """`#if A ... {  #else ... {  #endif`: both sides open the same brace, so counting both breaks every
    function after it. The same goes for `if (a &&  #else  if (b &&  #endif  c) {` with parentheses.
    When the branches of one #if chain change the brace or paren depth, keep only the first branch.
    Balanced branches are all kept (their calls are all useful). Inner chains are handled first.

    A lone `#if X ... {  #endif` (closed after the #endif, or by a matching `#if X ... }  #endif` later)
    is left alone unless the whole file ends up unbalanced; then such lone blocks are dropped until
    the braces balance again, so one stray brace no longer swallows every function after it."""
    def depth(a, b):
        text = "".join(out[a:b])
        return (text.count("{") - text.count("}"), text.count("(") - text.count(")"))

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    stack = []  # each: list of branch start offsets; branch i spans starts[i] .. next directive
    lone = []
    for start, line in offsets:
        directive = re.match(r"\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b", line)
        if not directive:
            continue
        kind, body = directive[1], start + len(line)
        if kind in ("if", "ifdef", "ifndef"):
            stack.append([[body, None]])
        elif kind in ("elif", "else") and stack:
            stack[-1][-1][1] = start
            stack[-1].append([body, None])
        elif kind == "endif" and stack:
            branches = stack.pop()
            branches[-1][1] = start
            if len(branches) > 1 and any(depth(a, b) != (0, 0) for a, b in branches):
                for a, b in branches[1:]:
                    blank(a, b)
            elif len(branches) == 1 and depth(*branches[0]) != (0, 0):
                lone.append(branches[0])
    for axis in (0, 1):
        total = depth(0, len(out))[axis]
        for a, b in lone:
            if total == 0:
                break
            d = depth(a, b)[axis]
            if d and (d > 0) == (total > 0) and abs(d) <= abs(total):
                blank(a, b)
                total -= d


def match_brace(text, i, open_c="{", close_c="}"):
    depth = 0
    for j in range(i, len(text)):
        if text[j] == open_c:
            depth += 1
        elif text[j] == close_c:
            depth -= 1
            if depth == 0:
                return j
    return len(text) - 1


def split_args(text, sep=","):
    """Split at top-level separators (commas by default)."""
    parts, depth, cur = [], 0, []
    for c in text:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == sep and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
    tail = "".join(cur).strip()
    if tail or parts:
        parts.append(tail)
    return parts


def parse_initializer(text):
    """`{ a, { b, &c }, d }` -> ['a', ['b', '&c'], 'd'] (whitespace-normalised strings)."""
    text = text.strip()
    if not text.startswith("{"):
        return " ".join(text.split())
    end = match_brace(text, 0)
    return [parse_initializer(part) for part in split_args(text[1:end]) if part]


class Lines:
    def __init__(self, text):
        self.starts = [0] + [m.end() for m in re.finditer(r"\n", text)]

    def at(self, offset):
        return bisect_right(self.starts, offset)


def balance(text):
    """How far the file is from balanced braces and parentheses (0 = balanced)."""
    return abs(text.count("{") - text.count("}")) + abs(text.count("(") - text.count(")"))


def restore_orphans(pruned, plain):
    """A dead branch removed by known macros can hold the `)` or `}` that closes a live line (a macro
    whose `)` sits inside a string, say). Put back just those unmatched closers (or openers) of the
    removed regions, as many as the file needs to balance again; every other character stays blank."""
    out = list(pruned)
    regions, start = [], None
    for k, (a, b) in enumerate(zip(pruned, plain)):
        differs = a != b
        if differs and start is None:
            start = k
        elif start is not None and not differs and b not in " \t\n":
            regions.append((start, k))
            start = None
    if start is not None:
        regions.append((start, len(plain)))
    for open_c, close_c in (("(", ")"), ("{", "}")):
        closers, openers = [], []
        for a, b in regions:
            stack = []
            for k in range(a, b):
                if out[k] != plain[k]:
                    if plain[k] == open_c:
                        stack.append(k)
                    elif plain[k] == close_c:
                        if stack:
                            stack.pop()
                        else:
                            closers.append(k)
            openers.extend(stack)
        text = "".join(out)
        total = text.count(open_c) - text.count(close_c)
        for k in (closers if total > 0 else openers if total < 0 else ()):
            if total == 0:
                break
            out[k] = plain[k]
            total += -1 if total > 0 else 1
    return "".join(out)


RENAME = re.compile(rf"^[ \t]*#[ \t]*define[ \t]+({IDENT})[ \t]+({IDENT})[ \t]*(?://.*|/\*.*)?$", re.M)


def live_renames(text, base, known):
    """`#define proc_c proc` in a branch that is compiled: a function written as `proc_c` is linked as
    `proc` (#79). Each define is tested by putting a marker on its (blanked) line and pruning the file."""
    found = [(m.start(), m[1], m[2]) for m in RENAME.finditer(text) if m[2] not in KEYWORDS and not m[1].isupper()
             and re.search(rf"^{re.escape(m[1])}\s*\(|[\w*]\s+{re.escape(m[1])}\s*\([^;]*$", text, re.M)]
    if not any(name != value for _, name, value in found):
        return {}
    marked = list(base)
    for k, (offset, _, _) in enumerate(found):
        tag = f"_cfdef{k}_"
        if base[offset:offset + len(tag)].strip():
            continue
        marked[offset:offset + len(tag)] = tag
    live = drop_if0(text, "".join(marked), known)
    targets = defaultdict(set)
    for k, (_, name, value) in enumerate(found):
        if f"_cfdef{k}_" in live:
            targets[name].add(value)
    return {name: next(iter(v)) for name, v in targets.items() if len(v) == 1 and name not in v}


DEBUG_CODE_BLOCK = re.compile(r"\bDEBUG_CODE_BEGIN\s*\(\s*\)\s*;?(.*?)\bDEBUG_CODE_END\s*\(\s*\)", re.S)
DEBUG_CODE_CALL = re.compile(r"\bDEBUG_CODE\s*\(")


def debug_code_off(known):
    """True when `DEBUG_CODE (...)` / `DEBUG_CODE_BEGIN ()` blocks are not built in: MDEPKG_NDEBUG is set, or
    the module's PcdDebugPropertyMask lacks DEBUG_PROPERTY_DEBUG_CODE_ENABLED (0x04). Unknown -> False."""
    if not known:
        return False
    if "MDEPKG_NDEBUG" in known.get("defined", ()) or (
            "MDEPKG_NDEBUG" in known and "MDEPKG_NDEBUG" not in known.get("undefined", ())):
        return True
    mask = (known.get("pcd") or {}).get("PcdDebugPropertyMask")
    try:
        return mask is not None and not int(str(mask).rstrip("uUlL"), 0) & 0x04
    except ValueError:
        return False


def blank(text, start, end):
    return text[:start] + "".join("\n" if ch == "\n" else " " for ch in text[start:end]) + text[end:]


def drop_debug_code(cleaned):
    """Blank DEBUG_CODE blocks (keeping line numbers): with debug code off they are not compiled."""
    for m in reversed(list(DEBUG_CODE_BLOCK.finditer(cleaned))):
        cleaned = blank(cleaned, m.start(), m.end())
    for m in reversed(list(DEBUG_CODE_CALL.finditer(cleaned))):
        close = match_brace(cleaned, m.end() - 1, "(", ")")
        if close > m.end():
            cleaned = blank(cleaned, m.start(), close + 1)
    return cleaned


def scan(text, known=None):
    if "\r" in text:
        # Windows checkouts are CRLF: `$` in a MULTILINE pattern does not match before `\r`, which made
        # every `#define A B` line invisible to RENAME (Round-12 A1). Line numbers stay the same.
        text = text.replace("\r\n", "\n")
    literals = []
    base = clean(text, literals)
    undecided = set()
    cleaned = drop_if0(text, base, known, undecided)
    fallback = restored = False
    if known:
        # Pruning with known macros must not make the file less balanced than keeping every branch:
        # a dead branch can hold the `)` or `}` that pairs with a live line. Fall back for this file.
        plain = drop_if0(text, base)
        if balance(cleaned) > balance(plain):
            cleaned, restored = restore_orphans(cleaned, plain), True
            if balance(cleaned) > balance(plain):
                cleaned, fallback, restored = plain, True, False
    debug_off = debug_code_off(known) and ("DEBUG_CODE" in cleaned)
    if debug_off:
        cleaned = drop_debug_code(cleaned)
    lines = Lines(cleaned)
    raw_lines = text.splitlines()
    result = {"functions": [], "globals": [], "structs": {}, "aliases": {}, "memberTypes": {},
              "defines": numeric_defines(raw_lines)}
    result["_literals"] = [(o, s) for o, s in literals if not cleaned[o].isspace()]
    result["_known"] = known
    if debug_off:
        result["debugCodeDropped"] = True
    if undecided:
        result["undecided"] = sorted(undecided)
    if fallback:
        result["pruneFallback"] = True
    if restored:
        result["pruneRestored"] = True
    result["renames"] = live_renames(text, base, known)
    # Every `#define name_c name` of the file, live or not: the linker map can still decide (#79).
    cands = defaultdict(set)
    if "#" in text:
        for m in RENAME.finditer(text):
            if m[1] != m[2] and not m[1].isupper() and m[2] not in KEYWORDS:
                cands[m[1]].add(m[2])
    result["renameCandidates"] = {k: sorted(v) for k, v in cands.items()}
    result["fileVars"] = {}
    result["externs"] = []   # `extern TYPE mX;`: a declaration of someone else's variable, not a definition
    result["classes"] = {}
    result["classFields"] = {}
    i, n, stmt = 0, len(cleaned), 0
    scopes = []   # open `extern "C" {` / `namespace X {` / `class X {`: (closing offset, class name or "")
    while i < n:
        c = cleaned[i]
        if c == ";":
            head = cleaned[stmt:i]
            alias = re.search(rf"typedef\s+struct\s+({IDENT})\s+({IDENT})\s*$", head)
            if alias:
                result["aliases"][alias[2]] = alias[1]
            elif "(" not in head:
                cls = scopes[-1][1] if scopes else ""
                is_extern = re.search(r"\bextern\b", head) is not None
                for t, v in DECL.findall(head + ";"):
                    if t not in NOT_TYPE and v not in NOT_TYPE:
                        result["fileVars"].setdefault(v, t)
                        if is_extern:
                            result["externs"].append(v)
                        if cls:
                            result["classFields"].setdefault(cls, {}).setdefault(v, t)
            stmt = i + 1
        elif c == "}" and scopes and scopes[-1][0] == i:
            scopes.pop()
            stmt = i + 1
        elif c == "(":
            # At file level a `(` never spans a `;` or `{`: a stray one (a macro whose `)` sits in a
            # string, a branch dropped by the preprocessor) must not swallow every function after it.
            close = match_brace(cleaned, i, "(", ")")
            stop = min((p for p in (cleaned.find(";", i, close), cleaned.find("{", i, close)) if p >= 0),
                       default=-1)
            i = stop - 1 if stop >= 0 else close
        elif c == "{":
            head = cleaned[stmt:i]
            end = match_brace(cleaned, i)
            opened = OPEN_SCOPE.search(head)
            if opened and "=" not in head:
                # Transparent block: keep scanning inside it, so its functions are not skipped.
                scopes.append((end, opened[1] or ""))
                if opened[1]:
                    bases = re.search(r":([^{]*)$", head)
                    result["classes"][opened[1]] = [b for b in re.findall(IDENT, bases[1] if bases else "")
                                                    if b not in ("public", "private", "protected", "virtual", "final")]
                stmt = i + 1
            elif "=" in head:
                _global(result, head, cleaned, i, end, lines)
                semi = cleaned.find(";", end)
                i = end if semi < 0 else semi
                stmt = i + 1
            elif re.search(r"\b(struct|union|enum)\b[^()]*$", head):
                # `struct X {` / `typedef struct _X {`; a parameter `IN struct sockaddr *A` is not one
                semi = cleaned.find(";", end)
                semi = n if semi < 0 else semi
                _struct(result, head, cleaned[i + 1:end], cleaned[end + 1:semi])
                i, stmt = semi, semi + 1
            else:
                init = CTOR_INIT.search(head)
                fhead = head[:init.start() + 1] if init else head
                func = FUNC_HEAD.search(fhead)
                name = re.sub(r"\s+", "", func[1]) if func else ""
                if func and name.rsplit("::", 1)[-1] not in KEYWORDS and not re.search(r"\bextern\s*$", head):
                    cls = next((sc[1] for sc in reversed(scopes) if sc[1]), "")
                    if cls and "::" not in name:
                        name = f"{cls}::{name}"
                    _function(result, name, cleaned, stmt + func.start(), i, end, lines, raw_lines,
                              head=fhead[func.start():],
                              static=bool(re.search(r"\b(?:STATIC|static)\b", fhead[:func.start()])))
                i, stmt = end, end + 1
        i += 1
    result.pop("_literals", None)
    result.pop("_known", None)
    if undecided:
        for fn in result["functions"]:
            if fn["line"] in undecided:
                fn["conditional"] = True   # defined only if an #if we could not evaluate holds
            for call in fn["calls"] + fn["memberCalls"]:
                if call["line"] in undecided:
                    call["undecided"] = True
    return result


def _global(result, head, cleaned, start, end, lines):
    left = head.rsplit("=", 1)[0]
    left = re.sub(r"\[[^\]]*\]", " ", left).split()
    if not left:
        return
    name = re.sub(r"\W", "", left[-1])
    types = [t for t in left[:-1] if t not in ("STATIC", "static", "GLOBAL_REMOVE_IF_UNREFERENCED", "CONST", "const")]
    result["globals"].append({
        "name": name, "type": types[-1] if types else "", "line": lines.at(start), "end": lines.at(end),
        "init": parse_initializer(cleaned[start:end + 1]),
        "rows": table_rows(cleaned, start, end, lines, result.get("_literals", ())),
    })


DEFINE_NUM = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)\s+\(?\s*((?:0[xX][0-9A-Fa-f]+|\d+)[uUlL]*)\s*\)?\s*(?://.*|/\*.*)?$")


NUMBER_ONLY = re.compile(r"\(?\s*(?:\(\s*\w+\s*\)\s*)?-?(?:0[xX][0-9A-Fa-f]+|\d+)[uUlL]*\s*\)?")


DEFINE_SWITCH = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)\s*(?://.*|/\*.*)?$")


def numeric_defines(raw_lines):
    """`#define NAME 0x0A51` -> [(line, NAME, value)]: lets a search by value find the name used in tables."""
    out = []
    for number, line in enumerate(raw_lines, 1):
        if "define" in line:
            match = DEFINE_NUM.match(line)
            if match:
                out.append((number, match[1], match[2]))
            else:
                switch = DEFINE_SWITCH.match(line)
                if switch and not re.search(r"_H_*$|^_+[A-Z]", switch[1]):   # include guards are not switches
                    out.append((number, switch[1], ""))   # `#define FEATURE_X`: a switch, no value
    return out


def table_rows(cleaned, start, end, lines, literals):
    """Top-level elements of an initialiser as (line, text): what a search for a table entry should hit.
    String literals inside the row (blanked in `cleaned`) are added back."""
    rows, depth, parens, row_start = [], 0, 0, None

    def flush(stop):
        text = " ".join(re.sub(r'(?:\bL)?"', " ", cleaned[row_start:stop]).split())
        strs = [s for o, s in literals if row_start <= o < stop]
        if strs:
            text += " " + " ".join(f'"{s}"' for s in strs)
        # A bare number per row is a byte/word array (AML, logos, GUID data): noise for search.
        if text.strip("{} ,") and not NUMBER_ONLY.fullmatch(text.strip()):
            rows.append((lines.at(row_start), text[:300]))

    for k in range(start, end + 1):
        c = cleaned[k]
        if c in "([":
            parens += 1
        elif c in ")]":
            parens -= 1
        elif c == "{":
            depth += 1
            if depth == 2 and row_start is None:
                row_start = k
            continue
        elif c == "}":
            depth -= 1
            if depth == 0:
                if row_start is not None:
                    flush(k)
                break
            continue
        if depth == 1 and parens == 0 and c == ",":
            if row_start is not None:
                flush(k)
            row_start = None
            continue
        if depth == 1 and row_start is None and not c.isspace():
            row_start = k
    return rows


def _struct(result, head, body, tail):
    names = []
    tag = re.search(rf"\b(?:struct|union)\s+({IDENT})\s*$", head)
    if tag:
        names.append(tag[1])
    if re.search(r"\btypedef\b", head):
        names.extend(t for t in re.findall(IDENT, tail) if t not in ("CONST", "const"))
    members, types = [], {}
    for decl in split_args(body, ";"):
        if not decl:
            continue
        fp = FP_MEMBER.search(decl)
        if fp:
            members.append(fp[1])
            continue
        decl = re.sub(r"\[[^\]]*\]|:\s*\d+", " ", decl)
        parts = split_args(decl)   # `UINT32 A, B;` declares two members
        idents = [t for t in re.findall(IDENT, parts[0] if parts else "") if t not in ("CONST", "const", "VOLATILE", "volatile")]
        if len(idents) >= 2:
            members.append(idents[-1])
            types[idents[-1]] = idents[-2]   # `EFI_PCI_IO_PROTOCOL_ACCESS Mem;` -> Mem: EFI_PCI_IO_PROTOCOL_ACCESS
            for extra in parts[1:]:
                name = re.findall(IDENT, extra)
                if name:
                    members.append(name[-1])
                    types[name[-1]] = idents[-2]
    for name in names:
        result["structs"][name] = members
        result["memberTypes"][name] = types


PARAM_SKIP = {"IN", "OUT", "OPTIONAL", "CONST", "const", "EFIAPI", "VOID", "void", "UNALIGNED", "volatile"}


def param_names(head):
    """Parameter names in order, from the function head `T Name (IN A *X, IN UINTN Y)`."""
    m = re.search(r"\(((?:[^()]|\([^()]*\))*)\)\s*(?:const\b.*)?$", head.strip(), re.S)
    if not m:
        return []
    out = []
    for part in split_args(m[1]):
        # `VOID **Out` is a type and a name too: VOID only stands alone in `(VOID)`.
        names = [t for t in re.findall(r"[A-Za-z_]\w*", re.sub(r"\[[^\]]*\]", "", part))
                 if t not in PARAM_SKIP or (t in ("VOID", "void") and "*" in part)]
        out.append(names[-1] if len(names) >= 2 else "")
    return out if any(out) else []


def declared_types(text):
    """Variable -> declared type for parameters and locals (first declaration wins)."""
    out = {}
    for t, v in DECL.findall(text):
        if t not in NOT_TYPE and v not in NOT_TYPE and t not in KEYWORDS:
            out.setdefault(v, t)
    return out


def _function(result, name, cleaned, head_start, body_start, body_end, lines, raw_lines, head="", static=False):
    body = cleaned[body_start:body_end + 1]
    calls, members, assigns = [], [], []
    dead = dead_after_guard(body, body_start, result.get("_known"))
    dead_line = None
    if dead is not None:
        # Everything after an always-taken early return is not compiled into a live path.
        body = body[:dead - body_start] + "".join("\n" if ch == "\n" else " " for ch in body[dead - body_start:])
        result["deadGuards"] = result.get("deadGuards", 0) + 1
        dead_line = lines.at(len(cleaned[:dead].rstrip()) - 1)   # the guard's last line: the last one that runs
    for m in CALL.finditer(body):
        callee = m[1]
        if callee in KEYWORDS:
            continue
        offset = body_start + m.start(1)
        open_paren = body_start + m.end() - 1
        close = match_brace(cleaned, open_paren, "(", ")")
        args = split_args(cleaned[open_paren + 1:close])
        line = lines.at(offset)
        before = body[:m.start(1)].rstrip()
        if before.endswith(("->", ".")) and not before.endswith(".."):
            recv = MEMBER_CALL.search(body[:m.end()])
            receiver = " ".join(recv[1].split()) if recv else ""
            members.append({"member": callee, "receiver": receiver, "line": line, "args": args,
                            "op": recv[2] if recv else "->"})
        else:
            calls.append({"name": callee, "line": line, "args": args})
    ptr_assigns = [{"target": " ".join(m[1].split()), "member": m[2], "value": " ".join(m[3].split())}
                   for m in PTR_ASSIGN.finditer(body)]
    ptr_assigns += [{"target": "", "member": m[1], "value": "", "maker": m[2]} for m in FIELD_CALL_ASSIGN.finditer(body)
                    if m[2] not in KEYWORDS]
    call_assigns = {}
    for m in CALL_ASSIGN.finditer(body):
        call_assigns.setdefault(m[1], m[2])
    member_call_assigns = {}
    for m in MEMBER_CALL_ASSIGN.finditer(body):
        member_call_assigns.setdefault(m[1], " ".join(m[2].split()))
    var_assigns = {}
    for m in VAR_ASSIGN.finditer(body):
        var_assigns.setdefault(m[1], " ".join(m[2].split()))
    var_copies = {}
    for m in VAR_COPY.finditer(body):
        var_copies.setdefault(m[1], " ".join(m[2].split()))
    var_aliases = {}
    for m in VAR_ALIAS.finditer(body):
        if m[2] not in KEYWORDS and m[2] not in ("NULL", "TRUE", "FALSE") and m[1] != m[2]:
            var_aliases.setdefault(m[1], m[2])
    returns = sorted({" ".join(m[1].split()) for m in RETURN_OBJ.finditer(body)})
    for m in ASSIGN.finditer(body):
        assigns.append({"target": " ".join(m[1].split()), "member": m[2], "value": m[3],
                        "line": lines.at(body_start + m.start())})
    start_line = lines.at(head_start)
    strings = [(lines.at(o), " ".join(s.split())) for o, s in result.get("_literals", ())
               if body_start <= o <= body_end and (dead is None or o < dead)]
    result["functions"].append({
        "name": name, "line": start_line, "end": lines.at(body_end),
        "calls": calls, "memberCalls": members, "assigns": assigns, "strings": strings,
        "ptrAssigns": ptr_assigns, "callAssigns": call_assigns, "memberCallAssigns": member_call_assigns,
        "varAssigns": var_assigns, "varCopies": var_copies, "varAliases": var_aliases, "returns": returns,
        "vars": declared_types(head + " " + body), "params": param_names(head), "static": static,
        # Every name the compiled body mentions (a call, `&Fn`, a local initialiser, `return Fn;`): what
        # keeps another function linked in (#72).
        "idents": sorted(sys.intern(n) for n in set(re.findall(IDENT, body)) - KEYWORDS if not n.isupper()),
    })
    if dead_line:
        result["functions"][-1]["liveTo"] = dead_line


def snippet(raw_lines, line):
    if 1 <= line <= len(raw_lines):
        return raw_lines[line - 1].strip()[:200]
    return ""


ASM_NAME = r"(?:ASM_PFX\s*\(\s*(\w+)\s*\)|(\w+))"
ASM_GLOBAL = re.compile(rf"^\s*(?:global|\.globl|\.global|ASM_GLOBAL|PUBLIC)\s+{ASM_NAME}", re.I)
ASM_LABEL = re.compile(rf"^\s*{ASM_NAME}\s*:")
ASM_PROC = re.compile(r"^\s*(\w+)\s+PROC\b", re.I)
ASM_CALL = re.compile(rf"^\s*(?:call|jmp)\s+(?:near\s+|qword\s+|dword\s+)?{ASM_NAME}\s*(?:;.*)?$", re.I)


def scan_asm(text):
    """NASM / GAS / MASM: exported labels become functions (no body parsing beyond `call`/`jmp` targets),
    so C callers of CpuSleep, AsmCpuid, InternalMemScanMem64 ... resolve and the asm shows up in the flow."""
    lines = text.splitlines()
    exported = set()
    for line in lines:
        code = line.split(";", 1)[0]
        m = ASM_GLOBAL.match(code)
        if m:
            exported.add(m[1] or m[2])
    starts = []
    for number, line in enumerate(lines, 1):
        code = line.split(";", 1)[0].split("//", 1)[0]
        m = ASM_LABEL.match(code) or ASM_PROC.match(code)
        name = (m[1] or (m[2] if m.lastindex and m.lastindex >= 2 else None)) if m else None
        if name and (name in exported or ASM_PROC.match(code)):
            starts.append((number, name))
    functions = []
    for k, (number, name) in enumerate(starts):
        end = starts[k + 1][0] - 1 if k + 1 < len(starts) else len(lines)
        calls = []
        for at in range(number, end):
            m = ASM_CALL.match(lines[at].split(";", 1)[0].split("//", 1)[0] + "")
            if m and (m[1] or m[2]) and (m[1] or m[2]).lower() not in ("rax", "rbx", "rcx", "rdx", "eax", "ebx", "ecx", "edx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                calls.append({"name": m[1] or m[2], "line": at + 1, "args": []})
        functions.append({"name": name, "line": number, "end": end, "calls": calls, "memberCalls": [],
                          "assigns": [], "strings": [], "vars": {}, "asm": True})
    return {"functions": functions, "globals": [], "structs": {}, "aliases": {}, "memberTypes": {},
            "defines": [], "fileVars": {}, "classes": {}}
