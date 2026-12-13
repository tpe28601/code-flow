"""Read-only queries over flow.db, shared by the CLI, the web UI and the MCP server."""

from collections import deque
import json
from pathlib import Path
import re

from code_flow import db, platforms
from code_flow.paths import ToolError, read_text
from code_flow.sources import BOOT_PHASE_LINKS, BOOT_PHASES, PHASES

FLOW_KINDS = ("calls", "calls_via_protocol", "registers", "entry", "notify", "smi_handler", "implemented_by",
              "fp_assign")
ALL_KINDS = FLOW_KINDS + ("installs", "locates", "depends_on", "reads_pcd", "writes_pcd", "next", "uses_table",
                          "table_fn")
BOOT_ROUTE_KINDS = FLOW_KINDS + ("installs", "uses_table", "table_fn", "reads_pcd", "writes_pcd")
CONFIDENCE_RANK = {"exact": 0, "rule": 1, "guess": 2}
MAX_LIMIT = 200


def number(text):
    text = (text or "").strip().rstrip("uUlL")
    if not re.fullmatch(r"0[xX][0-9A-Fa-f]+|\d+", text):
        return None
    return int(text, 16) if text.lower().startswith("0x") else int(text)


def canon(word):
    """Numbers are searched in the canonical form the indexer appends to table rows (`0xa51`).
    Short decimals (`12`) are too common to mean an id, so only hex or 3+ digits count."""
    num = number(word)
    if num is None or (not word.lower().startswith("0x") and len(word) < 3):
        return ""
    return f"0x{num:x}"


def like(text, start="%", end="%"):
    """A LIKE pattern that matches `text` literally: `_` and `%` are common in C names and file names and
    used to act as wildcards (`Timer_` found TimerDxe; 0.6.0). Use with `ESCAPE '\\'`."""
    return start + re.sub(r"([\\%_])", r"\\\1", text) + end


LOG_NEWLINE = re.compile(r"\r\n|\r|\n")


def split_log(text):
    """Log lines the way an editor numbers them: CRLF, LF and a lone CR each end a line (Round-12 D1).
    Form feeds and other controls do not (splitlines() would break on those and shift the numbers)."""
    return LOG_NEWLINE.split(text)


class Flow:
    def __init__(self, data, platform):
        self.platform = platforms.get(data, platform)
        self.repo = Path(self.platform["repo"])
        self.db_file = platforms.db_path(data, platform)
        self.conn = db.open_ro(self.db_file)
        self._names = {}

    def close(self):
        self.conn.close()

    # ---------- basics ----------
    def module_name(self, mid):
        if not mid:
            return ""
        if mid not in self._names:
            row = self.conn.execute("SELECT name FROM nodes WHERE id=?", (mid,)).fetchone()
            self._names[mid] = row["name"] if row else mid
        return self._names[mid]

    def brief(self, row):
        row = dict(row)
        out = {"id": row["id"], "kind": row["kind"], "name": row["name"]}
        if row.get("phase"):
            out["phase"] = row["phase"]
        if row.get("module") and row["module"] != row["id"]:
            out["module"] = self.module_name(row["module"])
        if row.get("file"):
            out["at"] = f"{row['file']}:{row['line_start']}" if row.get("line_start") else row["file"]
        return out

    def get_row(self, nid):
        row = self.conn.execute("SELECT * FROM nodes WHERE id=?", (nid,)).fetchone()
        if not row:
            raise ToolError("NODE_NOT_FOUND", f"找不到節點：{nid}")
        return row

    def lookup(self, ref, kinds=None):
        """Accept a node id or a name. A name matching several nodes raises AMBIGUOUS with candidates."""
        if not isinstance(ref, str) or not ref.strip():
            raise ToolError("INVALID_ARGUMENTS", "需要節點 id 或名稱。")
        ref = ref.strip()
        row = self.conn.execute("SELECT * FROM nodes WHERE id=?", (ref,)).fetchone()
        if row:
            return row
        sql = "SELECT * FROM nodes WHERE name=? COLLATE NOCASE"
        rows = self.conn.execute(sql, (ref,)).fetchall()
        if kinds:
            rows = [r for r in rows if r["kind"] in kinds] or rows
        if len(rows) == 1:
            return rows[0]
        if not rows:
            raise ToolError("NODE_NOT_FOUND", f"建置集中找不到「{ref}」。可以先用 find_entry 搜尋。")
        raise ToolError("AMBIGUOUS", f"「{ref}」對應 {len(rows)} 個節點，請改用 id。",
                        candidates=[self.brief(r) for r in rows[:20]])

    def edge_dict(self, row, other_side):
        edge = {"kind": row["kind"], "confidence": row["confidence"], "node": self.brief(other_side)}
        if row["file"]:
            edge["at"] = f"{row['file']}:{row['line']}" if row["line"] else row["file"]
        if row["snippet"]:
            edge["code"] = row["snippet"]
        return edge

    def edges(self, nid, direction, kinds=None, limit=50, offset=0):
        col, other = ("src", "dst") if direction == "out" else ("dst", "src")
        kinds = tuple(kinds or ALL_KINDS)
        marks = ",".join("?" * len(kinds))
        query = (f"SELECT e.*, n.id nid, e.rowid ordinal FROM edges e JOIN nodes n ON n.id=e.{other} "
                 f"WHERE e.{col}=? AND e.kind IN ({marks})")
        args = (nid, *kinds)
        if nid.startswith("phase:") and "next" in kinds:
            # Existing indexes can still have DXE -> SMM -> BDS. Read the primary order without rebuilding.
            query += f" AND (e.kind != 'next' OR e.{other} NOT LIKE 'phase:%')"
            current = 0 if direction == "out" else 1
            link = next((pair for pair in BOOT_PHASE_LINKS if pair[current] == nid), None)
            if link:
                query += (" UNION ALL SELECT ?, ?, 'next', 'exact', NULL, NULL, NULL, n.id, 0 "
                          "FROM nodes n WHERE n.id=?")
                args += (*link, link[1 - current])
        rows = self.conn.execute(query + " ORDER BY kind, line, ordinal LIMIT ? OFFSET ?",
                                 (*args, limit + 1, offset)).fetchall()
        more = len(rows) > limit
        out = []
        for row in rows[:limit]:
            out.append((row, self.get_row(row["nid"])))
        return out, more

    def relations(self, ref, direction, limit, offset):
        if direction not in ("in", "out"):
            raise ToolError("INVALID_ARGUMENTS", "direction 必須是 in 或 out。")
        row = self.lookup(ref)
        edges, more = self.edges(row["id"], direction, limit=limit, offset=offset)
        return {"node": self.brief(row), "relations": [self.edge_dict(edge, other) for edge, other in edges],
                "more": more, "offset": offset + len(edges)}

    # ---------- MCP-facing tools ----------
    def get_node(self, ref):
        row = self.lookup(ref)
        out = self.brief(row)
        if row["attrs"]:
            out["attrs"] = json.loads(row["attrs"])
        if row["kind"] in ("module", "library"):
            copy = self.conn.execute("SELECT other_count FROM copies WHERE module=?", (row["id"],)).fetchone()
            out["otherCopies"] = copy["other_count"] if copy else 0
        if row["kind"] == "function" and row["file"] and row["line_start"]:
            # Calls inside this function that the indexer could not resolve, with the reason code.
            rows = self.conn.execute(
                "SELECT line, name, reason FROM unresolved WHERE file=? AND line BETWEEN ? AND ? ORDER BY line LIMIT 51",
                (row["file"], row["line_start"], row["line_end"] or row["line_start"])).fetchall()
            out["unresolved"] = [dict(r) for r in rows[:50]]
            if len(rows) > 50:
                out["unresolvedMore"] = True
        for direction in ("out", "in"):
            items, more = self.edges(row["id"], direction, limit=30)
            out["outgoing" if direction == "out" else "incoming"] = [self.edge_dict(e, n) for e, n in items]
            if more:
                out[f"{'outgoing' if direction == 'out' else 'incoming'}More"] = True
        return out

    def walk(self, ref, direction, depth=1, edge_kinds=None, limit=20):
        start = self.lookup(ref, ("function",))
        kinds = edge_kinds or FLOW_KINDS
        seen, out = {start["id"]}, []
        queue = deque([(start["id"], 0)])
        while queue and len(out) < limit:
            nid, level = queue.popleft()
            if level >= depth:
                continue
            items, _ = self.edges(nid, direction, kinds, limit=limit)
            for edge, node in items:
                if node["id"] in seen:
                    continue
                seen.add(node["id"])
                out.append({"depth": level + 1, "via": self.brief(self.get_row(nid))["name"],
                            **self.edge_dict(edge, node)})
                queue.append((node["id"], level + 1))
                if len(out) >= limit:
                    break
        return {"start": self.brief(start), "direction": "callers" if direction == "in" else "callees",
                "results": out, "truncated": bool(queue) and len(out) >= limit}

    def callers(self, ref, depth=1, edge_kinds=None, limit=20):
        return self.walk(ref, "in", depth, edge_kinds, limit)

    def callees(self, ref, depth=1, edge_kinds=None, limit=20):
        return self.walk(ref, "out", depth, edge_kinds, limit)

    def resolve_module(self, ref):
        ref = ref.strip()
        rows = self.conn.execute(
            "SELECT * FROM nodes WHERE kind IN ('module','library') AND (name=? COLLATE NOCASE OR id=? "
            "OR attrs LIKE ? ESCAPE '\\' OR file LIKE ? ESCAPE '\\')", (ref, ref, like(f'"guid": "{ref.upper()}"'), like("/" + ref, end=""))).fetchall()
        if not rows:
            raise ToolError("NODE_NOT_FOUND", f"這個平台的建置集沒有模組「{ref}」。")
        out = []
        for row in rows[:10]:
            copy = self.conn.execute("SELECT other_count FROM copies WHERE module=?", (row["id"],)).fetchone()
            files = [r["file"] for r in self.conn.execute(
                "SELECT DISTINCT file FROM nodes WHERE module=? AND kind='function' ORDER BY file", (row["id"],))]
            pos = self.conn.execute("SELECT seq, fv FROM dispatch WHERE module=?", (row["id"],)).fetchone()
            out.append({**self.brief(row), "attrs": json.loads(row["attrs"] or "{}"), "sourceFiles": files[:50],
                        "otherCopies": copy["other_count"] if copy else 0,
                        "dispatch": dict(pos) if pos else None,
                        "note": "只讀這裡列出的檔案；其他同名副本沒有在這個平台建置。"})
        return out

    def protocol_flow(self, ref):
        row = self.lookup(ref if ref.startswith("guid:") else ref, ("protocol", "ppi", "guid"))
        if row["kind"] not in ("protocol", "ppi", "guid"):
            raise ToolError("NOT_A_GUID", f"「{ref}」不是 Protocol／PPI／GUID。")
        groups = {"installedBy": ("in", "installs"), "locatedBy": ("in", "locates"),
                  "implementedBy": ("out", "implemented_by"), "notifies": ("out", "notify"),
                  "smiHandlers": ("out", "smi_handler"), "dependedOnBy": ("in", "depends_on")}
        out = {**self.brief(row), "attrs": json.loads(row["attrs"] or "{}")}
        for key, (direction, kind) in groups.items():
            items, more = self.edges(row["id"], direction, (kind,), limit=40)
            out[key] = [self.edge_dict(e, n) for e, n in items]
            if more:
                out[key + "More"] = True
        return out

    def trace(self, src, dst, max_depth=8, max_paths=3):
        a, b = self.lookup(src, ("function",)), self.lookup(dst, ("function",))
        paths, queue = [], deque([[a["id"]]])
        best = {a["id"]: 0}
        while queue and len(paths) < max_paths:
            path = queue.popleft()
            if len(path) > max_depth:
                continue
            items, _ = self.edges(path[-1], "out", FLOW_KINDS, limit=200)
            for edge, node in items:
                nid = node["id"]
                if nid in path:
                    continue
                if nid == b["id"]:
                    paths.append(path + [nid])
                    if len(paths) >= max_paths:
                        break
                    continue
                if best.get(nid, 99) < len(path):
                    continue
                best[nid] = len(path)
                queue.append(path + [nid])
        return {"from": self.brief(a), "to": self.brief(b),
                "paths": [[self.brief(self.get_row(n)) for n in p] for p in paths],
                "note": "" if paths else f"{max_depth} 層內沒有路徑（只走 calls / Protocol / callback 類的邊）。"}

    def boot_position(self, ref):
        row = self.lookup(ref, ("module",))
        if row["kind"] == "function":
            row = self.get_row(row["module"])
        pos = self.conn.execute("SELECT * FROM dispatch WHERE module=?", (row["id"],)).fetchone()
        if not pos:
            raise ToolError("NOT_DISPATCHED", f"「{row['name']}」不是會被 dispatch 的模組（可能是 library）。")
        around = self.conn.execute("SELECT * FROM dispatch WHERE seq BETWEEN ? AND ? ORDER BY seq",
                                   (pos["seq"] - 3, pos["seq"] + 3)).fetchall()
        return {"module": self.brief(row), "seq": pos["seq"], "phase": pos["phase"], "fv": pos["fv"],
                "orderSource": pos["source"],
                "neighbors": [{"seq": r["seq"], "name": self.module_name(r["module"]), "fv": r["fv"]} for r in around]}

    def boot_paths(self, ref, phase="", include_guess=False):
        """Find one shortest indexed route from dispatch to the selected node per phase."""
        phase = phase.upper()
        if phase and phase not in PHASES:
            raise ToolError("INVALID_ARGUMENTS", "找不到指定的開機階段。")
        start = self.lookup(ref)
        # No phase given: every phase, SMM included (SMM drivers are dispatched too; 0.5.1).
        goals = [phase] if phase else list(PHASES)
        result = {"node": self.brief(start), "paths": [], "membership": [], "truncated": False, "partial": None, "via": ""}
        if start["kind"] == "phase":
            if start["name"] in goals:
                result["paths"].append({"phase": start["name"], "nodes": [self.brief(start)], "edges": []})
            return result

        dispatched = {}
        for row in self.conn.execute("SELECT * FROM dispatch ORDER BY seq, rowid"):
            if row["phase"] in goals:
                dispatched.setdefault(row["module"], {}).setdefault(row["phase"], row)
        available = {p for phases in dispatched.values() for p in phases}
        start_id = start["id"]
        owner = start["module"]
        for pos in dispatched.get(owner, {}).values():
            if owner != start_id:
                result["membership"].append(self._boot_route(pos, [owner, start_id], [
                    {"src": owner, "dst": start_id, "kind": "contains", "confidence": "exact"}]))

        found, onward, depth_of, dead_ends, truncated = self._route_search(
            start_id, dispatched, available, include_guess, via_locates=False)
        if not found:
            # Nothing calls it (a callback registered through a variable, …), but what it gets with
            # LocateProtocol / LocatePpi must have been installed first: follow the installers instead (0.5.1).
            alt = self._route_search(start_id, dispatched, available, include_guess, via_locates=True)
            if alt[0]:
                found, onward, depth_of, dead_ends, truncated = alt
                result["via"] = "locates"
        result["truncated"] = truncated
        result["paths"] = [found[p] for p in goals if p in found]
        if len(found) == len(available):
            result["truncated"] = False
        if not result["paths"] and dead_ends:
            result["partial"] = self._dead_end(start_id, dead_ends, depth_of, onward, include_guess)
        elif not result["paths"]:
            # Every node reached upward has a caller, yet none leads to a dispatched module: the callers
            # form a closed loop (recursion, functions calling each other), or the search hit its limit.
            far = max(depth_of, key=lambda nid: (depth_of[nid], nid))
            ids, edges = self._chain(far, onward)
            nodes = [self.brief(self.get_row(nid)) for nid in ids]
            if result["truncated"]:
                reason, code = "往上追到搜尋上限（12 層或 4000 個節點）還沒到派送點，可以從最遠的節點再往上查。", "search_limit"
            else:
                reason, code = ("往上找到的呼叫者彼此互相呼叫（遞迴或循環），沒有一條通到派送點；"
                                "整個循環可能是經函式指標或註冊 API 進入的。"), "cycle"
            result["partial"] = {"nodes": nodes, "edges": edges, "root": nodes[0], "reason": reason, "code": code,
                                 "steps": len(edges)}
        return result

    def _chain(self, first, onward):
        """Walk `onward` from `first` back to the start node: the node ids and the edges between them."""
        ids, edges = [first], []
        while onward[ids[-1]] is not None:
            dst, row, flipped = onward[ids[-1]]
            if flipped:
                # A `locates` edge points from the node to the protocol; the route uses it the other way.
                edge = self.edge_dict(row, self.get_row(row["dst"]))
                edge.pop("node")
                edges.append({"src": row["src"], "dst": row["dst"], **edge})
            else:
                edge = self.edge_dict(row, self.get_row(dst))
                edge.pop("node")
                edges.append({"src": row["src"], "dst": dst, **edge})
            ids.append(dst)
        return ids, edges

    def _route_search(self, start_id, dispatched, available, include_guess, via_locates):
        queue, onward, found = deque([(start_id, 0)]), {start_id: None}, {}
        depth_of, dead_ends, truncated = {start_id: 0}, [], False
        marks = ",".join("?" * len(BOOT_ROUTE_KINDS))
        confidence_filter = "" if include_guess else " AND confidence != 'guess'"
        order = " ORDER BY CASE confidence WHEN 'exact' THEN 0 WHEN 'rule' THEN 1 ELSE 2 END, kind, line, rowid"
        incoming = f"SELECT * FROM edges WHERE dst=? AND kind IN ({marks})" + confidence_filter + order
        located = "SELECT * FROM edges WHERE src=? AND kind='locates'" + confidence_filter + order
        max_depth, node_budget = 12, 4000
        while queue and len(found) < len(available):
            nid, depth = queue.popleft()
            for hit_phase, pos in dispatched.get(nid, {}).items():
                if hit_phase not in found:
                    ids, edges = self._chain(nid, onward)
                    found[hit_phase] = self._boot_route(pos, ids, edges)
            if len(found) == len(available):
                break
            if depth >= max_depth or len(onward) >= node_budget:
                truncated = True
                continue
            parents = 0
            steps = [(edge, edge["src"], False) for edge in self.conn.execute(incoming, (nid, *BOOT_ROUTE_KINDS))]
            if via_locates:
                steps += [(edge, edge["dst"], True) for edge in self.conn.execute(located, (nid,))]
            for edge, other, flipped in steps:
                parents += 1
                if other in onward:
                    continue
                if len(onward) >= node_budget:
                    truncated = True
                    break
                onward[other] = (nid, edge, flipped)
                depth_of[other] = depth + 1
                queue.append((other, depth + 1))
            if not parents:
                dead_ends.append(nid)
        return found, onward, depth_of, dead_ends, truncated

    def _dead_end(self, start_id, dead_ends, depth_of, onward, include_guess):
        """No route reached a dispatched module: show the longest chain found and why it stops there."""
        def rank(nid):
            row = self.get_row(nid)
            return (depth_of[nid], row and row["kind"] == "function")
        root = max(dead_ends, key=rank)
        ids, edges = self._chain(root, onward)
        kinds = {r["kind"]: r["n"] for r in self.conn.execute(
            "SELECT kind, count(*) AS n FROM edges WHERE dst=? GROUP BY kind", (root,))}
        guesses = 0 if include_guess else self.conn.execute(
            "SELECT count(*) FROM edges WHERE dst=? AND confidence='guess'", (root,)).fetchone()[0]
        unresolved = self.conn.execute("SELECT count(*) FROM unresolved WHERE name=?",
                                       (self.get_row(root)["name"],)).fetchone()[0]
        row = self.get_row(root)
        # Codes that occur: guess_only, no_caller (functions), no_flow_caller (mostly Protocol / GUID starts),
        # cycle and search_limit (see boot_paths). Every dispatched module has a dispatch row, so a module
        # never ends a chain here.
        if guesses:
            reason, code = f"只有推測的呼叫者（{guesses} 個），勾「包含推測」再查。", "guess_only"
        elif not kinds:
            # Not "nobody calls it": a function passed as an argument (event registration) or listed in a
            # struct / array initializer, and some direct calls, leave no edge in the index (Round-14).
            reason, code = ("索引沒有找到呼叫它的連線。把函式當引數傳給註冊 API、放在結構或陣列初始化裡、"
                            "經函式指標呼叫，都不會產生呼叫連線；請到原始碼搜尋它的名字確認" +
                            (f"（另有 {unresolved} 處同名呼叫沒有解出來）。" if unresolved else "。")), "no_caller"
        else:
            other = "、".join(sorted(kinds))
            reason, code = f"只有不算流程的關係（{other}），沿這些關係追不到派送點。", "no_flow_caller"
        nodes = [self.brief(self.get_row(nid)) for nid in ids]
        return {"nodes": nodes, "edges": edges, "root": nodes[0], "reason": reason, "code": code,
                "steps": len(edges)}

    def _boot_route(self, dispatch, ids, edges):
        phase = dispatch["phase"]
        phase_id = "phase:" + phase
        nodes = [{"id": phase_id, "name": phase, "kind": "phase"}]
        nodes.extend(self.brief(self.get_row(nid)) for nid in ids)
        nodes[1].update(seq=dispatch["seq"], fv=dispatch["fv"])
        first = {"src": phase_id, "dst": ids[0], "kind": "dispatch", "confidence": "exact"}
        return {"phase": phase, "source": dispatch["source"], "nodes": nodes, "edges": [first, *edges]}

    def find_entry(self, keywords, limit=20):
        """Search names and string literals inside the build set; return where each hit sits in the boot flow."""
        words = [w for w in re.split(r"[\s,;]+", keywords or "") if len(w) >= 2][:8]
        if not words:
            raise ToolError("INVALID_ARGUMENTS", "請給 1～8 個關鍵字。")
        scores, defines = {}, []
        for word in words:
            found = self.defines_for(word)
            defines.extend(found)
            terms = [word] + [d["name"] for d in found[:5]]
            for nid, how in (hit for term in terms for hit in self.search_one(term)):
                hit = scores.setdefault(nid, {"score": 0, "matched": set(), "how": set()})
                hit["score"] += 3 if how == "name" else 1
                hit["matched"].add(word)
                hit["how"].add(how)
        ranked = sorted(scores.items(), key=lambda kv: (-len(kv[1]["matched"]), -kv[1]["score"]))[:limit]
        out = []
        for nid, hit in ranked:
            row = self.get_row(nid)
            item = {**self.brief(row), "matched": sorted(hit["matched"]), "matchedBy": sorted(hit["how"])}
            item["position"] = self.position(row)
            if "string" in hit["how"]:
                terms = [t.lower() for t in words + [d["name"] for d in defines] + [canon(w) for w in words] if t]
                strings = self.conn.execute("SELECT line, text FROM strings WHERE node=? LIMIT 400", (nid,)).fetchall()
                item["strings"] = [f"L{s['line']}: {s['text']}" for s in strings
                                   if any(t in s["text"].lower() for t in terms)][:3]
            out.append(item)
        result = {"keywords": words, "results": out,
                  "hint": "先挑 1～3 個候選，用 callers／callees／protocol_flow 沿著有證據的邊追，再用 read_code 讀程式。"
                          "kind=table 是資料表（預設值、對照表、policy），strings 是命中的那幾列。"}
        if defines:
            result["defines"] = defines[:10]
        return result

    def defines_for(self, word):
        """#define names whose value is this number, or whose name contains the word."""
        num = db.sql_int(number(word))
        if num is not None:
            rows = self.conn.execute("SELECT name, value, file, line FROM defines WHERE num=? LIMIT 20", (num,))
        elif re.fullmatch(r"\w{3,}", word):
            rows = self.conn.execute("SELECT name, value, file, line FROM defines WHERE name LIKE ? ESCAPE '\\' LIMIT 20",
                                     (like(word),))
        else:
            return []
        return [{"name": r["name"], "value": r["value"], "at": f"{r['file']}:{r['line']}"} for r in rows]

    def search_one(self, word):
        if canon(word):
            # Table rows end with their numbers in canonical form, one per space-separated token.
            for row in self.conn.execute("SELECT DISTINCT node FROM strings WHERE text LIKE ? ESCAPE '\\' LIMIT 100",
                                         (like(f" {canon(word)} "),)):
                yield row["node"], "string"
        pattern = like(word)
        for row in self.conn.execute(
                "SELECT id FROM nodes WHERE name LIKE ? ESCAPE '\\' AND kind NOT IN ('phase') LIMIT 100", (pattern,)):
            yield row["id"], "name"
        for row in self.conn.execute("SELECT DISTINCT node FROM strings WHERE text LIKE ? ESCAPE '\\' LIMIT 100", (pattern,)):
            yield row["node"], "string"

    def position(self, row):
        parts = []
        module = self.get_row(row["module"]) if row["module"] and row["module"] != row["id"] else row
        if module["kind"] in ("module", "library"):
            parts.append(module["phase"] or ("Library" if module["kind"] == "library" else "?"))
            parts.append(module["name"])
        if row["kind"] in ("function", "table"):
            parts.append(row["name"])
        return " › ".join(p for p in parts if p)

    def read_code(self, ref=None, file=None, start=None, end=None):
        if ref:
            row = self.lookup(ref)
            file = row["file"]
            start = start or max(1, (row["line_start"] or 1) - 3)
            end = end or (row["line_end"] or start + 60) + 2
        if not file:
            raise ToolError("INVALID_ARGUMENTS", "需要節點或檔案。")
        known = self.conn.execute("SELECT 1 FROM nodes WHERE file=? LIMIT 1", (file,)).fetchone()
        if not known:
            raise ToolError("NOT_IN_BUILD_SET", "只能讀建置集內的檔案。")
        start = max(1, int(start or 1))
        end = min(int(end or start + 80), start + 199)
        path = (self.repo / file).resolve()
        if self.repo.resolve() not in path.parents:
            raise ToolError("NOT_IN_BUILD_SET", "只能讀 repo 內的檔案。")
        if not path.is_file():
            raise ToolError("SOURCE_MISSING", f"{file} 已經不在 repo 裡（索引建立後被刪除或搬走），請重建索引。")
        lines = read_text(path).splitlines()
        return {"file": file, "start": start, "end": min(end, len(lines)),
                "lines": [f"{n:>5}  {lines[n - 1]}" for n in range(start, min(end, len(lines)) + 1)]}

    PROBLEM = re.compile(r"ASSERT|!!!!|Exception|CpuDeadLoop|\bERROR\b|\b(?:fail(?:ed|ure)?|FAIL(?:ED)?)\b|"
                         r"\b(?:Not Found|Unsupported|Device Error|Time ?out|Out of Resources|Access Denied|Aborted|"
                         r"Security Violation|Invalid Parameter|Load Error)\b|\bhang", re.I)

    def analyze_log(self, path=None, text=None, tail=40, around=None, window=20, problems=60, boot=None,
                    marker=None, ignore=None):
        """A whole DEBUG log in one call, summarised for an agent: where it stopped (the last line, the
        module loaded last, the last line that maps to code), every ASSERT, the lines that look like
        errors with the function that printed them, the modules loaded last, and the tail (or the lines
        around one line number) with their functions. Any size: read and mapped in pieces.

        A log with several boots is split into them (`boots`): type, PEIM / driver counts, where each
        stopped, and which ASSERT came back in how many boots. `boot=N` adds that boot's full driver load
        order. `marker` (a regex such as the platform banner) is counted per boot; lines matching `ignore`
        (terminal menus and the like) never count as problems."""
        from code_flow import boots as bootsplit, logmap
        import bisect
        try:
            ignore_re = re.compile(ignore) if ignore else None
            if marker:
                re.compile(marker)
        except re.error as exc:
            raise ToolError("INVALID_ARGUMENTS", f"正規表示式寫錯了：{exc}")
        if path:
            source = Path(path).expanduser()
            if not source.is_file():
                raise ToolError("NOT_FOUND", f"找不到 log 檔：{path}")
            if source.stat().st_size > 512 * 1024 * 1024:
                raise ToolError("INVALID_ARGUMENTS", "log 超過 512 MB。")
            text = source.read_bytes().decode("utf-8", "replace")
        if not isinstance(text, str) or not text.strip():
            raise ToolError("INVALID_ARGUMENTS", "需要 log 檔路徑或內容。")
        lines = split_log(text)
        if lines and lines[-1] == "":
            lines.pop()
        matcher = logmap.matcher_for(self.conn, self.db_file)
        total, counts, state = len(lines), {}, None
        mapped = {}                    # line number -> item, only for the lines this summary shows
        asserts, found, loads, last, raw_asserts = [], [], [], None, []
        tail = max(1, min(int(tail or 40), 400))
        window = max(1, min(int(window or 20), 200))
        wanted = set(range(max(1, total - tail + 1), total + 1))
        if around:
            wanted |= set(range(max(1, int(around) - window), min(total, int(around) + window) + 1))
        for start in range(0, total, 50000):
            out, state = logmap.map_lines(matcher, lines[start:start + 50000], start + 1, state)
            for item in out:
                counts[item["kind"]] = counts.get(item["kind"], 0) + 1
                raw_line = lines[item["n"] - 1][:1000]
                if not (ignore_re and ignore_re.search(raw_line)) and not bootsplit.SESSION.search(raw_line):
                    last = item   # a terminal menu line (`--ignore`) is not where the boot stopped
                if item["kind"] == "load":
                    loads.append(item)
                    del loads[:-20]
                elif item["kind"] == "assert":
                    asserts.append(item)
                    del asserts[:-50]
                if item["n"] in wanted:
                    mapped[item["n"]] = item
            for k, raw in enumerate(lines[start:start + 50000], start + 1):
                if "ASSERT" in raw and bootsplit.ASSERT.search(raw[:1000]):
                    raw_asserts.append(k)
                    del raw_asserts[:-50]
                    continue
                if self.PROBLEM.search(raw[:1000]) and not bootsplit.SESSION.search(raw[:1000]) \
                        and not (ignore_re and ignore_re.search(raw[:1000])):
                    found.append(k)
                    del found[:-problems]
        # Error-looking lines outside the tail: map each on its own (without the running module, which
        # only breaks ties, so a few may stay "not sure").
        # An ASSERT the mapper could not tie to a source file still counts as an ASSERT.
        mapped_asserts = {a["n"] for a in asserts}
        found = sorted(set(found) | {n for n in raw_asserts if n not in mapped_asserts})
        del found[:-problems]
        extra = {}
        for n in found:
            if n not in mapped:
                hit = logmap.map_lines(matcher, [lines[n - 1]], n)[0]
                if hit:
                    extra[n] = hit[0]
        briefs = {}

        def brief(nid):
            if nid not in briefs:
                row = self.conn.execute("SELECT * FROM nodes WHERE id=?", (nid,)).fetchone()
                briefs[nid] = self.brief(row) if row else {"id": nid}
            return briefs[nid]

        def show(n, item=None):
            item = item or mapped.get(n) or extra.get(n)
            out = {"n": n, "text": lines[n - 1].rstrip("\r")[:400]}
            if item:
                node = brief(item["id"])
                out["function" if item["kind"] != "load" else "loads"] = node.get("name")
                at = node.get("at")
                if item.get("line") and at:
                    at = at.rsplit(":", 1)[0] + f":{item['line']}"
                if at:
                    out["at"] = at
                if item.get("module") and item["kind"] != "load":
                    out["module"] = self.module_name(item["module"])
                if item.get("sure") is False:
                    out["sure"] = False
                    out["others"] = len(item.get("candidates") or ()) + (item.get("more") or 0)
            return out

        result = {"total": total, "matched": sum(counts.values()), "counts": counts,
                  "stopped": {"lastLine": show(total) if total else None,
                              "lastMapped": show(last["n"], last) if last else None,
                              "lastLoaded": show(loads[-1]["n"], loads[-1]) if loads else None,
                              "phase": (state or {}).get("phase", "")},
                  "asserts": sorted([dict(show(a["n"], a), expr=a.get("expr", "")) for a in asserts] +
                                    [show(n) for n in raw_asserts if n not in mapped_asserts],
                                    key=lambda a: a["n"])[-50:],
                  "problems": [show(n) for n in found if n not in raw_asserts],
                  "recentLoads": [show(a["n"], a) for a in loads[-10:]],
                  "tail": [show(n) for n in range(max(1, total - tail + 1), total + 1)]}
        if around:
            lo, hi = max(1, int(around) - window), min(total, int(around) + window)
            result["around"] = [show(n) for n in range(lo, hi + 1)]
        split = bootsplit.split_boots(lines, marker, self.PROBLEM, ignore_re)
        starts = [b["lineStart"] for b in split["boots"]]

        def boot_of(n):
            k = bisect.bisect_right(starts, n)
            return k if k else None
        for key in ("asserts", "problems", "tail", "recentLoads"):
            for row in result[key]:
                row["boot"] = boot_of(row["n"])
        detail = None
        for b in split["boots"]:
            b["problems"] = len(b["problems"])
            if boot and b["seq"] == int(boot):
                detail = dict(b)
            del b["driverOrder"]
        if len(split["boots"]) > 60:
            # Hundreds of boots (a soak test): the first and last 30, the middle by count only.
            split["omitted"] = len(split["boots"]) - 60
            split["boots"] = split["boots"][:30] + split["boots"][-30:]
        result["boots"] = split
        if boot:
            if not detail:
                raise ToolError("NOT_FOUND", f"沒有第 {boot} 次開機（這份 log 共 {split['count']} 次）。")
            result["bootDetail"] = detail
        return result

    def source_path(self, ref=None, file=None, line=None):
        """-> (absolute path, line) of a node's (or a build-set file's) source, only inside the repo."""
        if ref:
            row = self.lookup(ref)
            file, line = row["file"], line or row["line_start"]
        if not file:
            raise ToolError("INVALID_ARGUMENTS", "需要節點或檔案。")
        if not self.conn.execute("SELECT 1 FROM nodes WHERE file=? LIMIT 1", (file,)).fetchone():
            raise ToolError("NOT_IN_BUILD_SET", "只能開建置集內的檔案。")
        path = (self.repo / file).resolve()
        if self.repo.resolve() not in path.parents or not path.is_file():
            raise ToolError("NOT_IN_BUILD_SET", "只能開 repo 內存在的檔案。")
        return path, max(1, int(line or 1))

    # ---------- web-facing ----------
    def dispatch_span(self, phase):
        span = self.conn.execute("SELECT COUNT(*) c, MIN(seq) lo, MAX(seq) hi FROM dispatch WHERE phase=?",
                                 (phase,)).fetchone()
        out = {"total": span["c"]}
        for key, seq in (("first", span["lo"]), ("last", span["hi"])):
            hit = self.conn.execute("SELECT * FROM dispatch WHERE phase=? AND seq=?", (phase, seq)).fetchone()
            if hit:
                out[key] = {**self.brief(self.get_row(hit["module"])), "seq": hit["seq"], "fv": hit["fv"]}
        return out

    def dispatch_groups(self, nid):
        row = self.lookup(nid, ("phase",))
        groups = self.conn.execute("SELECT COALESCE(fv, '') fv, COUNT(*) count FROM dispatch WHERE phase=? "
                                   "GROUP BY COALESCE(fv, '') ORDER BY MIN(seq), fv", (row["name"],))
        return {"groups": [dict(group) for group in groups], **self.dispatch_span(row["name"])}

    def child_edges(self, nid, directions, limit, offset):
        # Page the ordered union of relationship groups, so offsets never skip later groups.
        if not directions:
            return []
        queries, args = [], []
        for order, (direction, kinds) in enumerate(directions):
            col, other = ("src", "dst") if direction == "out" else ("dst", "src")
            marks = ",".join("?" * len(kinds))
            queries.append(f"SELECT e.*, n.id nid, ? group_order, e.rowid ordinal FROM edges e "
                           f"JOIN nodes n ON n.id=e.{other} WHERE e.{col}=? AND e.kind IN ({marks})")
            args.extend((order, nid, *kinds))
        query = " UNION ALL ".join(queries) + " ORDER BY group_order, kind, line, ordinal LIMIT ? OFFSET ?"
        return self.conn.execute(query, (*args, limit + 1, offset)).fetchall()

    def children(self, nid, limit=50, offset=0, fv=None):
        row = self.get_row(nid)
        kind = row["kind"]
        nodes, edges, extra = [], [], {}
        more = False
        if kind == "phase":
            group_filter = " AND COALESCE(fv, '')=?" if fv is not None else ""
            args = (row["name"], fv) if fv is not None else (row["name"],)
            rows = self.conn.execute("SELECT * FROM dispatch WHERE phase=?" + group_filter +
                                     " ORDER BY seq LIMIT ? OFFSET ?", (*args, limit + 1, offset)).fetchall()
            more = len(rows) > limit
            for r in rows[:limit]:
                node = self.get_row(r["module"])
                nodes.append({**self.brief(node), "seq": r["seq"], "fv": r["fv"]})
                edges.append({"src": nid, "dst": node["id"], "kind": "contains", "confidence": "exact"})
            extra = self.dispatch_span(row["name"])
        else:
            directions = {"module": [("out", ("entry", "depends_on"))],
                          "library": [("out", ("entry",))],
                          "function": [("out", ("calls", "calls_via_protocol", "registers", "installs", "locates",
                                                "reads_pcd", "writes_pcd", "fp_assign", "uses_table"))],
                          "table": [("in", ("uses_table",)), ("out", ("table_fn",))],
                          "protocol": [("in", ("installs",)), ("out", ("implemented_by", "notify", "smi_handler")),
                                       ("in", ("locates", "depends_on"))],
                          "ppi": [("in", ("installs",)), ("out", ("implemented_by", "notify")), ("in", ("locates",))],
                          "guid": [("in", ("installs",)), ("out", ("notify", "smi_handler")), ("in", ("locates",))],
                          "event": [("out", ("notify",))], "smi": [("out", ("smi_handler",))],
                          "pcd": [("in", ("reads_pcd", "writes_pcd"))]}.get(kind, [])
            rows = self.child_edges(nid, directions, limit, offset)
            more = len(rows) > limit
            for row_edge in rows[:limit]:
                edge = self.edge_dict(row_edge, self.get_row(row_edge["nid"]))
                nodes.append(edge.pop("node"))
                edges.append({"src": row_edge["src"], "dst": row_edge["dst"], **edge})
        return {"node": self.brief(row), "nodes": nodes, "edges": edges, "more": more, "offset": offset + limit, **extra}

    def search(self, q, limit=30):
        q = (q or "").strip()
        if len(q) < 2:
            return []
        rows = self.conn.execute(
            "SELECT * FROM nodes WHERE name LIKE ? ESCAPE '\\' AND kind != 'phase' "
            "ORDER BY (name = ? COLLATE NOCASE) DESC, length(name) LIMIT ?", (like(q), q, limit)).fetchall()
        out = [self.brief(r) for r in rows]
        if len(out) < limit:
            for r in self.conn.execute(
                    "SELECT s.node, s.line, s.text FROM strings s WHERE s.text LIKE ? ESCAPE '\\' LIMIT ?",
                    (like(q), limit - len(out))):
                out.append({**self.brief(self.get_row(r["node"])), "string": f"L{r['line']}: {r['text']}"})
        return out

    def search_files(self, q, max_files=8, per_file=80):
        """Source files of the build set whose name (or, with a `/`, whose path) contains `q`, each with the
        functions and tables indexed from it. Files that are not in the build set have no nodes, so they
        never show up here."""
        q = (q or "").strip().replace("\\", "/")
        if len(q) < 2:
            return []
        low = q.lower()
        by_path = "/" in q
        files = {}
        for row in self.conn.execute(
                "SELECT file, count(*) AS n FROM nodes WHERE file LIKE ? ESCAPE '\\' AND kind IN ('function', 'table') "
                "GROUP BY file", (like(q),)):
            base = row["file"].rsplit("/", 1)[-1]
            if not by_path and low not in base.lower():
                continue
            stem = base.rsplit(".", 1)[0].lower()
            rank = 0 if low in (base.lower(), stem) else 1 if base.lower().startswith(low) else 2
            files[row["file"]] = (rank, len(row["file"]), row["n"])
        out = []
        for file in sorted(files, key=lambda f: files[f][:2])[:max_files]:
            rows = self.conn.execute(
                "SELECT * FROM nodes WHERE file=? AND kind IN ('function', 'table') ORDER BY line_start, name LIMIT ?",
                (file, per_file)).fetchall()
            module = rows[0]["module"] if rows else ""
            out.append({"file": file, "module": self.module_name(module) if module else "",
                        "phase": rows[0]["phase"] if rows else "", "count": files[file][2],
                        "items": [self.brief(r) for r in rows]})
        return out

    INDEXED_EXT = (".c", ".cpp", ".h", ".nasm", ".asm", ".s")
    SOURCE_STATUS = {
        "scanned": "有掃描，但檔案裡沒有函式或資料表：可能只有 #define、宣告或常數，或函式都被這個平台不成立的 #if 剪掉。",
        "not_in_image": "所屬模組（{module}）有建置，但不在映像裡，所以不列入索引。",
        "other_toolchain": "INF 標明這個檔案只給其他工具鏈編譯（{module}）。",
        "missing": "INF（{module}）列了這個檔案，但 repo 裡找不到。",
        "type_not_indexed": "{ext} 這類檔案不進索引（只讀 .c、.cpp、.h、.nasm、.asm、.s）。",
    }

    def file_note(self, q):
        """Why a file search found nothing (Round-14 #3): too short, a type the indexer does not read, or
        what happened to the file when the index was built."""
        q = (q or "").strip().replace("\\", "/")
        if len(q) < 2:
            return {"code": "too_short", "reason": "請至少輸入 2 個字元。"}
        low = q.lower()
        base = low.rsplit("/", 1)[-1]
        ext = "." + base.rsplit(".", 1)[1] if "." in base else ""
        looks_like_file = bool(ext) or "/" in q
        has_table = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sources'").fetchone()
        if has_table:
            column = "file" if "/" in q else "lower(replace(file, rtrim(file, replace(file, '/', '')), ''))"
            rows = self.conn.execute(
                f"SELECT file, module, status FROM sources WHERE {column} LIKE ? ESCAPE '\\' LIMIT 200", (like(low),)).fetchall()
            def short(r):
                name = r["file"].lower().rsplit("/", 1)[-1]
                return name, name.rsplit(".", 1)[0]
            exact = [r for r in rows if base in short(r)] or rows
            if exact:
                order = ["scanned", "not_in_image", "other_toolchain", "missing", "type_not_indexed"]
                best = min(exact, key=lambda r: order.index(r["status"]) if r["status"] in order else 99)
                name = best["file"].rsplit("/", 1)[-1]
                text = self.SOURCE_STATUS.get(best["status"], best["status"]).format(
                    module=best["module"], ext="." + name.rsplit(".", 1)[-1] if "." in name else name)
                return {"code": best["status"], "file": best["file"], "reason": f"{name}：{text}"}
        if ext and ext not in self.INDEXED_EXT:
            return {"code": "type_not_indexed", "reason": self.SOURCE_STATUS["type_not_indexed"].format(ext=ext)}
        if not looks_like_file:
            return None
        if not has_table:
            return {"code": "unknown", "reason": "索引裡沒有這個檔案：可能這個平台沒有編它、它只有 #define／常數，"
                                                   "或函式都被 #if 剪掉。重建索引後可以看到確切原因。"}
        return {"code": "not_in_build", "reason": "這個平台的建置清單裡沒有這個檔案（可能是其他平台或其他副本的檔案）。"}

    def find_files(self, q):
        """Source files matching `q` with their functions, or why there are none (CLI / MCP form)."""
        files = self.search_files(q)
        return {"files": files, "note": None if files else self.file_note(q)}

    def map_log(self, text, limit=None, compact=False, first=1, state=None):
        """Which function printed each line of a DEBUG serial log (see logmap.py).

        compact: the web form. Each node is sent once in `nodes`, lines carry ids only, candidates are
        [id, line] pairs, so a 10 MB log does not turn into hundreds of MB of JSON. `first` / `state` let
        a long log be sent in pieces (the returned `state` goes with the next piece)."""
        from code_flow import logmap
        if not isinstance(text, str) or not text.strip():
            raise ToolError("INVALID_ARGUMENTS", "需要 log 內容。")
        lines = split_log(text)
        if lines and lines[-1] == "":
            lines.pop()
        matcher = logmap.matcher_for(self.conn, self.db_file)
        mapped, state = logmap.map_lines(matcher, lines, first, state if isinstance(state, dict) else None)
        limited = bool(limit) and len(mapped) > limit
        if limit:
            mapped = mapped[:limit]
        ids = {item["id"] for item in mapped}
        for item in mapped:
            ids.update(c["id"] for c in item.get("candidates", ()))
        nodes = {}
        for nid in ids:
            row = self.conn.execute("SELECT * FROM nodes WHERE id=?", (nid,)).fetchone()
            if row:
                nodes[nid] = self.brief(row)
        counts = {}
        for item in mapped:
            counts[item["kind"]] = counts.get(item["kind"], 0) + 1
        result = {"total": len(lines), "matched": len(mapped), "counts": counts,
                  "truncated": len(lines) > logmap.MAX_LINES, "state": state}
        if limited:
            result["limited"] = limit     # more lines matched than `limit`; only the first are listed

        def site(nid, line):
            at = nodes.get(nid, {}).get("at")
            return at.rsplit(":", 1)[0] + f":{line}" if line and at else at

        if compact:
            # Node ids are long paths: lines point into the `nodes` list by number instead.
            order, index = [], {}

            def ref(nid):
                if nid not in index:
                    index[nid] = len(order)
                    order.append(nodes.get(nid, {"id": nid}))
                return index[nid]
            for item in mapped:
                item["id"] = ref(item["id"])
                module = item.pop("module", None)
                if module and item["kind"] != "load":
                    item["module"] = ref(module)
                if item.get("candidates"):
                    item["candidates"] = [[ref(c["id"]), c.get("line")] for c in item["candidates"]]
            result.update(nodes=order, lines=mapped)
            return result
        for item in mapped:
            node = nodes.get(item["id"], {"id": item["id"]})
            item["node"] = node
            if item.get("line") and node.get("at"):
                item["at"] = site(item["id"], item["line"])
            for cand in item.get("candidates", ()):
                brief = nodes.get(cand["id"], {"id": cand["id"]})
                cand.update(brief)
                cand["node"] = brief
                if cand.get("line") and brief.get("at"):
                    cand["at"] = site(cand["id"], cand["line"])   # where it prints, like item["at"]
        result.pop("state")
        result["lines"] = mapped
        return result

    def stats(self):
        meta = {r["key"]: json.loads(r["value"]) if r["key"] != "fts" else r["value"]
                for r in self.conn.execute("SELECT key, value FROM meta")}
        counts = {r["kind"]: r["c"] for r in self.conn.execute("SELECT kind, COUNT(*) c FROM nodes GROUP BY kind")}
        edges = {r["kind"]: r["c"] for r in self.conn.execute("SELECT kind, COUNT(*) c FROM edges GROUP BY kind")}
        unresolved = {r["reason"]: r["c"] for r in self.conn.execute(
            "SELECT reason, COUNT(*) c FROM unresolved GROUP BY reason")}
        sample = [dict(r) for r in self.conn.execute("SELECT * FROM unresolved LIMIT 20")]
        # Size of each boot phase, for the overview (modules and functions built into that phase).
        phases = {}
        for r in self.conn.execute(
                "SELECT phase, kind, COUNT(*) c FROM nodes WHERE kind IN ('module', 'function') "
                "AND COALESCE(phase, '') != '' GROUP BY phase, kind"):
            entry = phases.setdefault(r["phase"], {"modules": 0, "functions": 0})
            entry["modules" if r["kind"] == "module" else "functions"] = r["c"]
        return {"platform": self.platform["name"], "createdAt": meta.get("createdAt"), "gitHead": meta.get("gitHead"),
                "seconds": meta.get("seconds"), "nodes": counts, "edges": edges, "phases": phases, "unresolved": unresolved,
                "unresolvedSample": sample, "warnings": meta.get("warnings", [])[:20]}
