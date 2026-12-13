"""Split a serial log that holds several boots, and count what each boot did.

One EDK2 boot goes PEI -> DXE and never back: a PEIM dispatched (`Loading PEIM at ...`) after a DXE driver
was (`Loading driver at ...`) starts a new boot, and so does a PEIM loaded a second time in the same boot
(a reset before DXE: a board that keeps rebooting in PEI). Both lines come from the EDK2 core, so this works on any
platform; counting gaps between lines or a platform banner does not (memory training can print tens of
thousands of lines inside one PEI phase, and a banner may sit before the captured part).
"""
import re

PEIM = re.compile(r"Loading PEIM at ")
PEIM_NAME = re.compile(r"Loading PEIM at 0x[0-9A-Fa-f]+ EntryPoint=0x[0-9A-Fa-f]+ ([^\s]+?)(?:\.efi)?\s*$", re.I)
DRIVER = re.compile(r"Loading driver at 0x[0-9A-Fa-f]+ EntryPoint=0x[0-9A-Fa-f]+ ([^\s]+?)(?:\.efi)?\s*$", re.I)
# A line that is exactly "Cold boot": the memory reference code trained memory in this boot.
COLD = re.compile(r"^\s*Cold boot\s*$", re.I)
ASSERT = re.compile(r"\bASSERT\b")
# Terminal programs write a header each time they (re)connect: a capture session, not a boot.
SESSION = re.compile(r"=~=~=~=~=|^-{3,} ?(?:log|session) (?:started|opened)", re.I)
NUMBERS = re.compile(r"0x[0-9A-Fa-f]+|\b\d+\b")


def assert_key(text):
    """The same ASSERT in different boots differs only in addresses and counters."""
    m = re.search(r"ASSERT.*", text)
    return NUMBERS.sub("#", (m[0] if m else text).strip())[:200]


def split_boots(lines, marker=None, problem=None, ignore=None):
    """-> {"boots": [...], "sessions": [line numbers], "recurring": [...]}.

    Each boot: seq, lineStart, lineEnd, type (cold / warm), peims, drivers (count), driverOrder (names in
    load order), firstDrivers, lastDrivers, lastDriverLine, asserts / problems (line numbers),
    markers (lines matching `marker`, e.g. the platform banner: one per boot is expected)."""
    marker_re = re.compile(marker) if marker else None
    boots, sessions, cur, seen_dxe = [], [], None, False

    def start(n):
        nonlocal cur, seen_dxe
        cur = {"seq": len(boots) + 1, "lineStart": n, "lineEnd": n, "type": "warm", "peims": 0,
               "driverOrder": [], "driverLines": [], "asserts": [], "problems": [], "markers": [],
               "peimNames": set()}
        boots.append(cur)
        seen_dxe = False

    for n, raw in enumerate(lines, 1):
        line = raw[:1000]
        if SESSION.search(line):
            sessions.append(n)
            continue
        if "Loading PEIM" in line and PEIM.search(line):
            m = PEIM_NAME.search(line)
            name = m[1].lower() if m else ""
            # A PEIM after DXE drivers, or the same PEIM a second time (a reset while still in PEI, 0.6.0),
            # starts a new boot.
            if cur is None or seen_dxe or (name and name in cur["peimNames"]):
                start(n)
            if name:
                cur["peimNames"].add(name)
            cur["peims"] += 1
            continue
        if "Loading driver" in line:
            m = DRIVER.search(line)
            if m:
                if cur is None:
                    start(n)
                seen_dxe = True
                cur["driverOrder"].append(m[1])
                cur["driverLines"].append(n)
                continue
        if cur is None:
            continue
        if COLD.match(line):
            cur["type"] = "cold"
        if ASSERT.search(line):
            cur["asserts"].append(n)
        elif problem is not None and problem.search(line) and not (ignore and ignore.search(line)):
            cur["problems"].append(n)
        if marker_re and marker_re.search(line):
            cur["markers"].append(n)
    for k, b in enumerate(boots):
        b["lineEnd"] = boots[k + 1]["lineStart"] - 1 if k + 1 < len(boots) else len(lines)
        order = b["driverOrder"]
        b["drivers"] = len(order)
        b["firstDrivers"] = order[:3]
        b["lastDrivers"] = order[-3:]
        b["lastDriverLine"] = b["driverLines"][-1] if b["driverLines"] else None
        del b["driverLines"]
        del b["peimNames"]
        if not marker_re:
            del b["markers"]
    # Same ASSERT in how many boots: "every boot" vs "once" is the first thing a failure report needs.
    groups = {}
    for b in boots:
        for n in b["asserts"]:
            g = groups.setdefault(assert_key(lines[n - 1]), {"text": lines[n - 1].strip()[:300], "boots": [], "lines": []})
            if b["seq"] not in g["boots"]:
                g["boots"].append(b["seq"])
            g["lines"].append(n)
    recurring = sorted(groups.values(), key=lambda g: (-len(g["boots"]), g["lines"][0]))
    for g in recurring:
        g["inBoots"] = f"{len(g['boots'])}/{len(boots)}"
        del g["lines"][20:]
    # Drivers some boots loaded and others did not: where a short boot stopped compared with the longest.
    longest = max(boots, key=lambda b: b["drivers"], default=None)
    if longest:
        full = longest["driverOrder"]
        for b in boots:
            got = set(b["driverOrder"])
            missing = [d for d in full if d not in got]
            b["missingVsLongest"] = {"count": len(missing), "first": missing[:10]} if b is not longest else None
            if b["missingVsLongest"] is None:
                del b["missingVsLongest"]
    return {"count": len(boots), "sessions": sessions, "boots": boots, "recurringAsserts": recurring[:30]}
