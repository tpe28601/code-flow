"""Code Flow MCP server over newline-delimited stdio JSON-RPC (read-only)."""

import argparse
import json
import os
from pathlib import Path
import re
import sys

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from code_flow import platforms
from code_flow.paths import ROOT, TOOL_ID, ToolError, data_dir, read_json
from code_flow.query import ALL_KINDS, Flow

PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
MAX_REQUEST = 1024 * 1024
TEXT = {"type": "string", "minLength": 1, "maxLength": 1024}
PLATFORM = {"platform": {**TEXT, "description": "平台名稱；只有一個平台時可省略"}}
NODE = {"node": {**TEXT, "description": "節點 id（例如 fn:Pkg/X.inf@X64#Func）或名稱"}}
KINDS = {"type": "array", "items": {"type": "string", "enum": list(ALL_KINDS)}, "maxItems": 14}


def integer(minimum, maximum):
    return {"type": "integer", "minimum": minimum, "maximum": maximum}


def tool(description, properties=None, required=()):
    return {"description": description,
            "inputSchema": {"type": "object", "properties": {**PLATFORM, **(properties or {})},
                            "required": list(required), "additionalProperties": False}}


TOOLS = {
    "list_platforms": tool("List BIOS platforms: whether each is indexed, when (createdAt), the git HEAD the index "
                           "came from and the repo's HEAD now (stale=true / behind=N commits: the index is older than "
                           "the code, results may be out of date), and where the boot order came from."),
    "find_entry": tool(
        "START HERE for an issue ticket. Search the platform's BUILT code only (function/module/GUID/PCD names "
        "debug strings, and rows of data tables such as property maps, policy and default-value tables) by keywords "
        "from the ticket (log text, error message, setup option, device name, an id like 0x0A51). Numbers match any "
        "spelling (0x0A51 = 0xA51 = 2641) and the #define names with that value. Returns candidates with their "
        "position in the boot flow; kind=table results list the matching rows.",
        {"keywords": {**TEXT, "description": "1-8 keywords separated by spaces"}, "limit": integer(1, 50)},
        ["keywords"]),
    "resolve_module": tool(
        "Module name, INF name or FILE_GUID -> the copy this platform actually builds (INF, source files, "
        "dispatch position) and how many other unbuilt copies exist. Use before opening any module file.",
        {"module": TEXT}, ["module"]),
    "get_node": tool("Details of one node with incoming/outgoing edges and evidence (file:line + code).",
                     NODE, ["node"]),
    "callers": tool(
        "Who reaches this function, including indirect paths: protocol member calls, function-pointer "
        "assignments, event/PPI notify callbacks and SMI handlers. Each result has confidence exact|rule|guess.",
        {**NODE, "depth": integer(1, 3), "edge_kinds": KINDS, "limit": integer(1, 50)}, ["node"]),
    "callees": tool("What this function calls or triggers, including protocol member calls and registered callbacks.",
                    {**NODE, "depth": integer(1, 3), "edge_kinds": KINDS, "limit": integer(1, 50)}, ["node"]),
    "protocol_flow": tool("Protocol/PPI/GUID -> who installs it, who locates it, which functions implement it, "
                          "which callbacks it notifies, and which modules depend on it (DEPEX).",
                          {"guid": {**TEXT, "description": "C name, e.g. gEfiCpuArchProtocolGuid"}}, ["guid"]),
    "trace": tool("Paths from one function to another (at most 3, shortest first).",
                  {"from": TEXT, "to": TEXT, "max_depth": integer(1, 10)}, ["from", "to"]),
    "boot_position": tool("Where a module sits in the dispatch order, with its neighbours.", {"module": TEXT},
                          ["module"]),
    "read_code": tool("Read source of a node (function/module) or a file range (max 200 lines). Only files in the "
                      "build set can be read.",
                      {"node": TEXT, "file": TEXT, "start": integer(1, 10**7), "end": integer(1, 10**7)}),
    "index_stats": tool("Counts of nodes/edges, unresolved items and warnings of the last index run."),
    "boot_paths": tool(
        "How the boot reaches this node: the shortest indexed route from a phase (SEC/PEI/DXE/SMM/BDS dispatch) "
        "to the function/table/protocol, one per phase. With no route, `partial` gives the longest chain found, "
        "the node where it stops and why (code no_caller / guess_only / no_flow_caller / cycle / search_limit). "
        "via='locates' means nothing calls it and the route goes through whoever installs a protocol/PPI it "
        "locates (an inferred route).",
        {**NODE, "phase": {**TEXT, "description": "SEC, PEI, DXE, SMM or BDS; omit for all"},
         "guess": integer(0, 1)}, ["node"]),
    "search_files": tool(
        "Source files of the build set whose name (or path, with a /) contains the text, each with the functions "
        "and tables defined in it. With no match, `note` says why: a type the index does not read (.asl, .vfr, "
        ".uni…), a file the platform does not build, a file with no functions (#if pruned / only #define), "
        "missing from the repo, or the module is not in the image.",
        {"q": {**TEXT, "description": "File name, part of it, or a path containing /"}}, ["q"]),
    "map_log": tool(
        "Paste lines of a BIOS DEBUG/serial log -> which function (file:line) printed each line, which module was "
        "loading (`Loading driver X.efi`) and where ASSERTs point. Use it to find where a failing boot stopped: "
        "map the last lines before the hang/ASSERT, then use callees/trace/read_code from that function. "
        "sure=false means the same text exists in several places; candidates lists the others. `limited` = more lines matched than `limit`; raise it or send fewer lines.",
        {"log": {"type": "string", "minLength": 1, "maxLength": 200000,
                 "description": "Log text, several lines (the last ~50-200 lines before the problem work best)"},
         "limit": integer(1, 500)}, ["log"]),
    "analyze_log": tool(
        "Check a whole BIOS DEBUG/serial log FILE (any size) in one call: where it stopped (last line, last "
        "module loaded, last line that maps to code), every ASSERT with its function and file:line, lines that "
        "look like errors (ERROR, failed, exceptions, EFI error names) with the function that printed them, the "
        "modules loaded last, and the tail of the log with each line's function. Start here when asked whether "
        "a log has a problem; then use read_code / callers / trace on the functions it names, and call again "
        "with `around` to see the lines around one line number. A capture holding several boots is split into "
        "boots (a PEIM loaded after DXE drivers = a new boot): `boots` gives each boot's line range, cold/warm, "
        "PEIM and driver counts, last drivers, and `recurringAsserts` says in how many boots each ASSERT came "
        "back (every boot = reproducible). Every ASSERT / problem line carries its `boot`. Pass `boot` for that "
        "boot's full driver load order.",
        {"path": {"type": "string", "minLength": 1, "maxLength": 1024,
                  "description": "Path of the log file on this computer"},
         "log": {"type": "string", "minLength": 1, "maxLength": 900000,
                 "description": "Log text, when there is no file (a request is at most 1 MB: pass `path` for "
                                "anything longer)"},
         "tail": integer(1, 400), "around": integer(1, 10**8), "window": integer(1, 200),
         "boot": integer(1, 10000),
         "marker": {"type": "string", "minLength": 1, "maxLength": 200,
                    "description": "Regex counted per boot, e.g. the platform's BIOS banner (one per boot expected)"},
         "ignore": {"type": "string", "minLength": 1, "maxLength": 200,
                    "description": "Regex of lines that are never problems (terminal program menus and the like)"}}),
}


class RpcError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def validate_arguments(name, arguments):
    schema = TOOLS[name]["inputSchema"]
    fields = schema["properties"]
    if not isinstance(arguments, dict) or arguments.keys() - fields.keys() or set(schema["required"]) - arguments.keys():
        raise ToolError("INVALID_ARGUMENTS", "Arguments must match the tool's input schema.")
    for key, value in arguments.items():
        rules = fields[key]
        kind = rules["type"]
        if kind == "string":
            valid = isinstance(value, str) and 1 <= len(value) <= rules.get("maxLength", 1024) and "\0" not in value
        elif kind == "integer":
            valid = type(value) is int and rules["minimum"] <= value <= rules["maximum"]
        elif kind == "array":
            valid = (isinstance(value, list) and len(value) <= rules["maxItems"]
                     and all(v in rules["items"]["enum"] for v in value))
        else:
            valid = False
        if not valid:
            raise ToolError("INVALID_ARGUMENTS", f"Invalid argument: {key}.")


def result_payload(value, is_error=False):
    result = {"content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False, separators=(",", ":"))}]}
    if is_error:
        result["isError"] = True
    return result


class Server:
    def __init__(self, data, default_platform=None):
        self.data = data
        self.default = default_platform or os.environ.get("CODE_FLOW_PLATFORM")
        self.initialized = False
        self.manifest = read_json(ROOT / "tool.json")

    def flow(self, platform):
        """Open a connection for one tool call; holding it would block re-indexing on Windows."""
        name = platform or self.default
        if not name:
            indexed = [p["name"] for p in platforms.list_all(self.data) if p["indexed"]]
            if len(indexed) != 1:
                raise ToolError("PLATFORM_REQUIRED", "有多個或沒有已索引的平台，請給 platform。", platforms=indexed)
            name = indexed[0]
        return Flow(self.data, name)

    def close(self):
        """Kept for callers; no connection outlives a tool call."""

    def dispatch(self, method, params):
        if method == "ping":
            return {}
        if method == "initialize":
            requested = params.get("protocolVersion")
            if not isinstance(requested, str) or not requested:
                raise RpcError(-32602, "initialize requires protocolVersion")
            self.initialized = True
            return {"protocolVersion": requested if requested in PROTOCOLS else PROTOCOLS[0],
                    "serverInfo": {"name": TOOL_ID, "version": self.manifest["version"]},
                    "capabilities": {"tools": {"listChanged": False}},
                    "instructions": "BIOS code flow of the platform's build set. For an issue ticket: find_entry -> "
                                    "callers/callees/protocol_flow -> read_code. Prefer edges with confidence "
                                    "exact/rule; verify guess edges in the source."}
        if not self.initialized:
            raise RpcError(-32002, "Server not initialized")
        if method == "tools/list":
            return {"tools": [{"name": name, **spec} for name, spec in TOOLS.items()]}
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or name not in TOOLS:
                raise RpcError(-32602, "Unknown tool")
            args = params.get("arguments") or {}
            try:
                validate_arguments(name, args)
                return result_payload(self.call(name, dict(args)))
            except ToolError as exc:
                return result_payload({"code": exc.code, "message": str(exc), "detail": exc.detail}, True)
            except OSError as exc:
                return result_payload({"code": "IO_ERROR", "message": str(exc)}, True)
        raise RpcError(-32601, "Method not found")

    def call(self, name, args):
        if name == "list_platforms":
            rows = []
            for p in platforms.list_all(self.data):
                index = p.get("index") or {}
                row = {"name": p.get("name"), "indexed": p.get("indexed"), "dbBytes": p.get("dbBytes"),
                       "createdAt": index.get("createdAt"), "gitHead": index.get("gitHead"),
                       "currentHead": p.get("currentHead"), "stale": p.get("stale", False),
                       "behind": p.get("behind"), "orderSource": index.get("orderSource"),
                       "indexing": p.get("indexing", False)}
                if p.get("error"):
                    row["error"] = p["error"]
                rows.append({k: v for k, v in row.items() if v is not None})
            return rows
        flow = self.flow(args.pop("platform", None))
        try:
            return self.query(flow, name, args)
        finally:
            flow.close()

    @staticmethod
    def query(flow, name, args):
        if name == "find_entry":
            return flow.find_entry(args["keywords"], args.get("limit", 20))
        if name == "resolve_module":
            return flow.resolve_module(args["module"])
        if name == "get_node":
            return flow.get_node(args["node"])
        if name in ("callers", "callees"):
            return getattr(flow, name)(args["node"], args.get("depth", 1), args.get("edge_kinds"),
                                       args.get("limit", 20))
        if name == "protocol_flow":
            return flow.protocol_flow(args["guid"])
        if name == "trace":
            return flow.trace(args["from"], args["to"], args.get("max_depth", 8))
        if name == "boot_position":
            return flow.boot_position(args["module"])
        if name == "read_code":
            return flow.read_code(args.get("node"), args.get("file"), args.get("start"), args.get("end"))
        if name == "index_stats":
            return flow.stats()
        if name == "boot_paths":
            return flow.boot_paths(args["node"], args.get("phase", ""), bool(args.get("guess", 0)))
        if name == "search_files":
            return flow.find_files(args["q"])
        if name == "map_log":
            result = flow.map_log(args["log"], args.get("limit", 200))
            for item in result["lines"]:
                item.pop("id", None)
                for cand in item.get("candidates", ()):
                    cand.pop("node", None)
            return result
        if name == "analyze_log":
            return flow.analyze_log(args.get("path"), args.get("log"), args.get("tail", 40), args.get("around"),
                                    args.get("window", 20), boot=args.get("boot"), marker=args.get("marker"),
                                    ignore=args.get("ignore"))
        raise ToolError("UNKNOWN_TOOL", name)


def error_payload(request_id, code, message):
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def handle_line(server, line):
    try:
        def reject_constant(value):
            raise ValueError(value)
        message = json.loads(line.decode("utf-8"), parse_constant=reject_constant)
    except (ValueError, RecursionError):
        return error_payload(None, -32700, "Parse error")
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
        return error_payload(None, -32600, "Invalid Request")
    if "id" not in message:
        return None
    request_id = message["id"]
    if type(request_id) not in (int, str):
        return error_payload(None, -32600, "Invalid Request ID")
    params = message.get("params", {})
    if not isinstance(params, dict):
        return error_payload(request_id, -32602, "params must be an object")
    try:
        return {"jsonrpc": "2.0", "id": request_id, "result": server.dispatch(message["method"], params)}
    except RpcError as exc:
        return error_payload(request_id, exc.code, str(exc))
    except Exception as exc:
        print(f"MCP request failed: {exc}", file=sys.stderr)
        return error_payload(request_id, -32603, "Internal error")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir")
    parser.add_argument("--platform", help="Default platform when a tool call omits it")
    args = parser.parse_args(argv)
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    try:
        server = Server(data_dir(args.data_dir), args.platform)
    except ToolError as exc:
        print(str(exc), file=sys.stderr)
        return exc.exit_code
    source, target = sys.stdin.buffer, sys.stdout.buffer
    while line := source.readline(MAX_REQUEST + 1):
        if len(line) > MAX_REQUEST:
            while line and not line.endswith(b"\n"):
                line = source.readline(MAX_REQUEST + 1)
            response = error_payload(None, -32600, "Request exceeds 1 MB")
        elif not line.strip():
            continue
        else:
            response = handle_line(server, line)
        if response is not None:
            try:
                target.write(json.dumps(response, ensure_ascii=True, allow_nan=False).encode("utf-8") + b"\n")
                target.flush()
            except BrokenPipeError:
                break
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
