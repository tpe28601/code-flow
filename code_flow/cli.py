"""Code Flow command line."""

import argparse
import json
from pathlib import Path
import sys

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from code_flow import bootlog, platforms
from code_flow.indexer import Indexer
from code_flow.paths import ROOT, TOOL_ID, ToolError, data_dir, read_json, read_text

QUERY_TOOLS = ("find_entry", "resolve_module", "get_node", "callers", "callees", "protocol_flow", "trace",
               "boot_position", "read_code", "index_stats", "children", "search", "boot_paths", "search_files")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ToolError("INVALID_ARGUMENTS", message)


def parser():
    common = Parser(add_help=False, argument_default=argparse.SUPPRESS)
    common.add_argument("--json", action="store_true", help="Print a TOOL-SPEC JSON response")
    common.add_argument("--data-dir", help="Override the user data directory")
    common.add_argument("--yes", action="store_true", help="Confirm overwrite / removal")
    main = Parser(description=__doc__, parents=[common])
    main.add_argument("--version", action="store_true", help="Print the tool version")
    commands = main.add_subparsers(dest="command")
    add = commands.add_parser("platform-add", parents=[common], help="Register a platform")
    add.add_argument("--name", required=True)
    add.add_argument("--repo", required=True, help="Repository root (EDK2 WORKSPACE)")
    add.add_argument("--build-dir", help="Build output, e.g. Build/<Plat>/RELEASE_<TOOLCHAIN>")
    add.add_argument("--fdf", help="Platform FDF (dispatch order by FV)")
    add.add_argument("--inf-list", help="INF list file or ai-index modules.md (when there is no build output)")
    add.add_argument("--packages-path", help="EDK2 PACKAGES_PATH, ';' separated (relative to repo or absolute)")
    add.add_argument("--image-report", help="JSON report of what went into the flash image (FVs and their files); "
                     "default: found by its shape in the build output folder")
    add.add_argument("--dsc", help="Platform DSC for $(MACRO) values (default: the .dsc next to the FDF)")
    add.add_argument("--define", action="append", default=[], metavar="NAME=VALUE",
                     help="Macro value, like build -D (repeatable); wins over the DSC")
    commands.add_parser("platforms", parents=[common], help="List platforms")
    remove = commands.add_parser("platform-remove", parents=[common], help="Remove a platform and its database")
    remove.add_argument("name")
    index = commands.add_parser("index", parents=[common], help="Build or rebuild the flow database")
    index.add_argument("--platform", required=True)
    index.add_argument("--finish", action="store_true",
                       help="Only swap in an index that was built but could not replace a locked flow.db")
    index.add_argument("--keep", type=int, help="How many databases to keep, the new one included (default 2)")
    log = commands.add_parser("import-bootlog", parents=[common], help="Use a DEBUG boot log as dispatch order")
    log.add_argument("--platform", required=True)
    log.add_argument("file", type=Path)
    maplog = commands.add_parser("map-log", parents=[common],
                                 help="Show which function printed each line of a DEBUG boot log")
    maplog.add_argument("--platform", required=True)
    maplog.add_argument("file", type=Path)
    alog = commands.add_parser("analyze-log", parents=[common],
                               help="Summarise a DEBUG boot log of any size: where it stopped, ASSERTs, errors, tail")
    alog.add_argument("--platform", required=True)
    alog.add_argument("--tail", type=int, default=40)
    alog.add_argument("--around", type=int)
    alog.add_argument("--boot", type=int, help="Also list the full driver load order of boot N")
    alog.add_argument("--marker", help="Regex counted per boot (e.g. the platform banner: one per boot expected)")
    alog.add_argument("--ignore", help="Regex of lines that never count as problems (terminal menus...)")
    alog.add_argument("file", type=Path)
    query = commands.add_parser("query", parents=[common], help="Run a query (same as the MCP tools)")
    query.add_argument("tool", choices=QUERY_TOOLS)
    query.add_argument("--platform", required=True)
    query.add_argument("args", nargs="*", help="key=value pairs, e.g. node=InitializeCpu depth=2")
    stats = commands.add_parser("stats", parents=[common], help="Show index statistics")
    stats.add_argument("--platform", required=True)
    return main


def parse_pairs(pairs):
    out = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep:
            raise ToolError("INVALID_ARGUMENTS", f"參數要寫成 key=value：{pair}")
        if value.isdigit():
            value = int(value)
        elif key == "edge_kinds":
            value = value.split(",")
        out[key] = value
    return out


def run_query(data, platform, tool, args):
    from code_flow.query import Flow
    flow = Flow(data, platform)
    try:
        if tool == "find_entry":
            return flow.find_entry(args["keywords"], args.get("limit", 20))
        if tool in ("callers", "callees"):
            return getattr(flow, tool)(args["node"], args.get("depth", 1), args.get("edge_kinds"), args.get("limit", 20))
        if tool == "trace":
            return flow.trace(args["from"], args["to"], args.get("max_depth", 8))
        if tool == "read_code":
            return flow.read_code(args.get("node"), args.get("file"), args.get("start"), args.get("end"))
        if tool == "index_stats":
            return flow.stats()
        if tool == "children":
            return flow.children(flow.lookup(args["node"])["id"], args.get("limit", 50), args.get("offset", 0))
        if tool == "search":
            return flow.search(args["q"])
        if tool == "boot_paths":
            return flow.boot_paths(args["node"], args.get("phase", ""), bool(args.get("guess", 0)))
        if tool == "search_files":
            return flow.find_files(str(args["q"]))
        key = {"resolve_module": "module", "get_node": "node", "protocol_flow": "guid", "boot_position": "module"}[tool]
        return getattr(flow, tool)(args[key])
    except KeyError as exc:
        raise ToolError("INVALID_ARGUMENTS", f"缺少參數：{exc.args[0]}") from exc
    finally:
        flow.close()


def execute(args):
    data = data_dir(getattr(args, "data_dir", None))
    command = args.command
    if command == "platform-add":
        return platforms.add(data, args.name, args.repo, args.build_dir, args.fdf, args.inf_list,
                             overwrite=getattr(args, "yes", False),
                             packages_path=getattr(args, "packages_path", None),
                             dsc=getattr(args, "dsc", None), defines=getattr(args, "define", None),
                             image_report=getattr(args, "image_report", None))
    if command == "platforms":
        return platforms.list_all(data)
    if command == "platform-remove":
        if not getattr(args, "yes", False):
            raise ToolError("CONFIRM_REQUIRED", "移除平台會刪掉它的資料庫，確定的話加 --yes。", 4)
        platforms.remove(data, args.name)
        return {"removed": args.name}
    if command == "index":
        record = platforms.get(data, args.platform)
        if getattr(args, "finish", False):
            from code_flow.indexer import finish
            return finish(platforms.db_path(data, args.platform),
                          keep=args.keep or record.get("limits", {}).get("keep_dbs", 2))

        def progress(stage, message):
            print(f"[{stage}] {message}", file=sys.stderr, flush=True)
        return Indexer(record, platforms.db_path(data, args.platform), progress, keep=args.keep).run()
    if command == "import-bootlog":
        return bootlog.import_log(data, args.platform, args.file)
    if command == "map-log":
        from code_flow.query import Flow
        flow = Flow(data, args.platform)
        try:
            return flow.map_log(read_text(args.file))
        finally:
            flow.close()
    if command == "analyze-log":
        from code_flow.query import Flow
        flow = Flow(data, args.platform)
        try:
            return flow.analyze_log(str(args.file), tail=args.tail, around=args.around, boot=args.boot,
                                    marker=args.marker, ignore=args.ignore)
        finally:
            flow.close()
    if command == "query":
        return run_query(data, args.platform, args.tool, parse_pairs(args.args))
    if command == "stats":
        return run_query(data, args.platform, "index_stats", {})
    raise ToolError("INVALID_ARGUMENTS", "請指定指令，或用 --help 看用法。")


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    as_json = "--json" in (argv if argv is not None else sys.argv[1:])
    try:
        args = parser().parse_args(argv)
        if getattr(args, "version", False):
            print(read_json(ROOT / "tool.json")["version"])
            return 0
        result = execute(args)
        if as_json:
            print(json.dumps({"ok": True, "tool": TOOL_ID, "command": args.command, "dryRun": False,
                              "result": result, "warnings": [], "error": None}, ensure_ascii=False))
        else:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except ToolError as exc:
        if as_json:
            print(json.dumps({"ok": False, "tool": TOOL_ID, "command": None, "dryRun": False, "result": None,
                              "warnings": [], "error": {"code": exc.code, "message": str(exc),
                                                        "detail": exc.detail}}, ensure_ascii=False))
        else:
            print(f"錯誤（{exc.code}）：{exc}", file=sys.stderr)
            if exc.detail:
                print(json.dumps(exc.detail, ensure_ascii=False, indent=2), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
