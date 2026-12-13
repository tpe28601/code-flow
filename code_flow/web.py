"""Code Flow local HTTP server (127.0.0.1 only, TOOL-SPEC security rules)."""

import argparse
import errno
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
from urllib.parse import parse_qs
import webbrowser

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from code_flow import bootlog, platforms
from code_flow.indexer import Indexer
from code_flow.paths import ROOT, ToolError, data_dir, pid_alive, read_json
from code_flow.query import Flow
from standalone_update import handle_update

MAX_BODY = 24 * 1024 * 1024   # a full DEBUG boot log can be several MB
CHILD_CAP = 2000  # most children one expand may return when the page asks for "no limit"
# Cytoscape 3.30.2 injects one fixed <style> element for its container; allow exactly that one by hash.
CYTOSCAPE_STYLE = "'sha256-pgvDUBa4IjFA2yuSJ2cqcyxmNYJMborsd0ORcRv9vw8='"
STATIC_FILES = {
    "/": ("index.html", "text/html"),
    "/index.html": ("index.html", "text/html"),
    "/style.css": ("style.css", "text/css"),
    "/app.js": ("app.js", "text/javascript"),
    "/ui-kit.css": ("ui-kit.css", "text/css"),
    "/tb-theme.js": ("tb-theme.js", "text/javascript"),
    "/tb-icons.js": ("tb-icons.js", "text/javascript"),
    "/tb-standalone-update.js": ("tb-standalone-update.js", "text/javascript"),
    "/tb-kit.js": ("tb-kit.js", "text/javascript"),
    "/tb-dirpicker.js": ("tb-dirpicker.js", "text/javascript"),
    "/plat.js": ("plat.js", "text/javascript"),
    "/vendor/cytoscape.min.js": ("vendor/cytoscape.min.js", "text/javascript"),
    "/vendor/dagre.min.js": ("vendor/dagre.min.js", "text/javascript"),
    "/vendor/cytoscape-dagre.js": ("vendor/cytoscape-dagre.js", "text/javascript"),
}


class HttpError(Exception):
    def __init__(self, status, code, message, **detail):
        super().__init__(message)
        self.status = status
        self.response = {"ok": False, "error": {"code": code, "message": message, "detail": detail}}


def loopback_origins(port):
    return (f"http://127.0.0.1:{port}", f"http://localhost:{port}")


class IndexJob:
    """At most one index run at a time, in a background thread. Other processes (the CLI, a second window)
    are kept out by the platform's index.lock (0.6.0)."""

    def __init__(self, data):
        self.data = data
        self.lock = threading.Lock()
        self.state = {"state": "idle"}
        self.cancel = None
        self.seq = 0

    def start(self, name):
        record = platforms.get(self.data, name)
        lock = platforms.folder(self.data, name) / "index.lock"
        try:
            holder = json.loads(lock.read_text(encoding="utf-8") or "{}")
        except (OSError, ValueError):
            holder = {}
        if holder.get("pid") and pid_alive(holder["pid"]):
            raise HttpError(409, "JOB_BUSY", "這個平台正在建立索引（另一個 Code Flow 視窗或 CLI），請等它完成。")
        with self.lock:
            if self.state.get("state") == "running":
                raise HttpError(409, "JOB_BUSY", "已經有索引工作在跑。")
            self.seq += 1
            self.cancel = threading.Event()
            self.state = {"state": "running", "id": self.seq, "platform": name, "stage": "", "message": "",
                          "startedAt": time.time()}
            state, cancel = self.state, self.cancel
        threading.Thread(target=self.run, args=(record, state, cancel), daemon=True).start()
        return dict(state)

    def stop(self):
        with self.lock:
            if self.state.get("state") != "running" or self.cancel is None:
                raise HttpError(409, "NO_JOB", "目前沒有在建立索引。")
            self.cancel.set()
            self.state["stopping"] = True
            return dict(self.state)

    def run(self, record, state, cancel):
        def progress(stage, message):
            state.update(stage=stage, message=message)
        try:
            meta = Indexer(record, platforms.db_path(self.data, record["name"]), progress, cancel=cancel).run()
            state.update(state="done", stats=meta["stats"], seconds=meta["seconds"], finishedAt=time.time())
        except ToolError as exc:
            final = "stopped" if exc.code == "CANCELLED" else "failed"
            state.update(state=final, error={"code": exc.code, "message": str(exc), "detail": exc.detail},
                         finishedAt=time.time())
        except Exception as exc:  # keep the server alive, report the failure
            traceback.print_exc(file=sys.stderr)
            state.update(state="failed", error={"code": "INTERNAL", "message": str(exc)}, finishedAt=time.time())


def int_arg(q, key, default=None, low=None, high=None):
    """A whole-number query argument; anything else is a 400, not a 500 (0.6.0)."""
    raw = q.get(key)
    if raw in (None, ""):
        return default
    if not re.fullmatch(r"-?[0-9]{1,12}", str(raw).strip()):
        raise HttpError(400, "INVALID_ARGUMENTS", f"{key} 必須是整數。")
    value = int(raw)
    if low is not None:
        value = max(low, value)
    if high is not None:
        value = min(high, value)
    return value


class Api:
    def __init__(self, data, manifest, server):
        self.data, self.manifest, self.server = data, manifest, server
        self.job = IndexJob(data)
        self.started = time.time()

    def flow(self, name):
        """Open a connection for one request. Windows cannot replace flow.db while any connection holds it,
        so nothing stays open between requests (opening SQLite takes about a millisecond)."""
        if not name:
            raise HttpError(400, "INVALID_ARGUMENTS", "需要 platform。")
        return Flow(self.data, name)

    def route(self, method, path, query, body):
        q = {k: v[-1] for k, v in query.items()}
        if method == "GET" and path == "/api/health":
            return 200, {"ok": True, "id": self.manifest["id"], "version": self.manifest["version"],
                         "pid": os.getpid(), "port": self.server.server_port,
                         "uptimeSec": int(time.time() - self.started)}
        if method == "GET" and path == "/api/info":
            return 200, {**self.manifest, "dataDir": str(self.data), "root": str(ROOT)}
        if method == "POST" and path == "/api/standalone-update":
            if self.server.managed:
                if body.get("action") == "check":
                    return 200, {"ok": True, "update": None, "managed": True}
                raise HttpError(403, "MANAGED_BY_HUB", "請從 Hub 更新工具。")
            return 200, handle_update(ROOT, body)
        if method == "GET" and path == "/api/platforms":
            return 200, {"ok": True, "platforms": platforms.list_all(self.data), "job": self.job.state,
                         "graphQueries": True, "bootPaths": True}
        if method == "POST" and path == "/api/platforms":
            record = platforms.add(self.data, body.get("name"), body.get("repo") or "", body.get("buildDir") or None,
                                   body.get("fdf") or None, body.get("infList") or None,
                                   overwrite=body.get("confirm") is True,
                                   packages_path=body.get("packagesPath") or None,
                                   dsc=body.get("dsc") or None, defines=body.get("defines") or None,
                                   image_report=body.get("imageReport") or None)
            return 200, {"ok": True, "platform": record}
        if method == "POST" and path == "/api/platforms/remove":
            name = body.get("name")
            if body.get("confirm") is not True:
                raise HttpError(400, "CONFIRM_REQUIRED", "刪除平台需要確認。")
            if self.job.state.get("state") == "running" and self.job.state.get("platform") == name:
                raise HttpError(409, "JOB_BUSY", "這個平台正在建立索引，先停止再刪除。")
            platforms.remove(self.data, name)
            return 200, {"ok": True, "removed": name}
        if method == "POST" and path == "/api/bootlog":
            name = body.get("platform")
            if body.get("clear") is True:
                platforms.get(self.data, name)
                return 200, {"ok": True, **bootlog.clear_log(self.data, name)}
            text = body.get("text")
            if not isinstance(text, str) or not text.strip():
                raise HttpError(400, "INVALID_ARGUMENTS", "需要 log 內容。")
            label = body.get("name") if isinstance(body.get("name"), str) else ""
            return 200, {"ok": True, **bootlog.import_log(self.data, name, text=text, label=label[:200])}
        if method == "POST" and path == "/api/index":
            return 200, {"ok": True, "job": self.job.start(body.get("platform"))}
        if method == "POST" and path == "/api/index/stop":
            return 200, {"ok": True, "job": self.job.stop()}
        if method == "GET" and path == "/api/job":
            return 200, {"ok": True, "job": self.job.state}
        flow = self.flow(q.get("platform") or (body or {}).get("platform"))
        try:
            return self.flow_route(flow, method, path, q, body or {})
        finally:
            flow.close()

    def flow_route(self, flow, method, path, q, body):
        if method == "GET" and path == "/api/children":
            offset = int_arg(q, "offset", 0, low=0)
            # limit 0 means "no limit"; still capped so one click can't freeze the browser.
            limit = int_arg(q, "limit", 50)
            limit = CHILD_CAP if limit <= 0 else min(limit, CHILD_CAP)
            return 200, {"ok": True, **flow.children(q.get("node", ""), limit, max(0, offset), fv=q.get("fv"))}
        if method == "GET" and path == "/api/dispatch":
            return 200, {"ok": True, **flow.dispatch_groups(q.get("node", ""))}
        if method == "GET" and path == "/api/relations":
            limit = int_arg(q, "limit", 30, low=1, high=100)
            offset = int_arg(q, "offset", 0, low=0)
            return 200, {"ok": True, **flow.relations(q.get("node", ""), q.get("direction"), limit, offset)}
        if method == "GET" and path == "/api/boot-paths":
            return 200, {"ok": True, **flow.boot_paths(q.get("node", ""), q.get("phase", ""), q.get("guess") == "1")}
        if method == "GET" and path == "/api/node":
            return 200, {"ok": True, "node": flow.get_node(q.get("node", ""))}
        if method == "GET" and path == "/api/search":
            files = flow.search_files(q.get("q", ""))
            return 200, {"ok": True, "results": flow.search(q.get("q", "")), "files": files, "fileNote": None if files else flow.file_note(q.get("q", ""))}
        if method == "GET" and path == "/api/code":
            return 200, {"ok": True, **flow.read_code(q.get("node") or None, q.get("file") or None,
                                                      int_arg(q, "start", None, low=1),
                                                      int_arg(q, "end", None, low=1))}
        if method == "GET" and path == "/api/trace":
            return 200, {"ok": True, **flow.trace(q.get("from", ""), q.get("to", ""))}
        if method == "POST" and path == "/api/logmap":
            first = body.get("first", 1)
            if not isinstance(first, int) or isinstance(first, bool) or first < 1:
                raise HttpError(400, "INVALID_ARGUMENTS", "first 必須是正整數。")
            return 200, {"ok": True, **flow.map_log(body.get("text"), compact=bool(body.get("compact", True)),
                                                    first=first, state=body.get("state"))}
        if method == "POST" and path == "/api/open":
            line = body.get("line")
            if line is not None and (not isinstance(line, int) or isinstance(line, bool)):
                raise HttpError(400, "INVALID_ARGUMENTS", "line 必須是整數。")
            target, line = flow.source_path(body.get("node") or None, body.get("file") or None, line)
            return 200, {"ok": True, **open_local(target, line, body.get("with"))}
        if method == "GET" and path == "/api/stats":
            stats = flow.stats()
            info = platforms.index_info(flow.db_file)
            stats["orderSource"] = info.get("orderSource", "")
            stats["orderSources"] = info.get("orderSources", {})
            return 200, {"ok": True, "stats": stats}
        raise HttpError(404, "NOT_FOUND", "沒有這個 API。")


def open_local(path, line, how):
    """Open a source file on this computer: in VS Code at the line (`code -g`), or selected in the file
    manager. The editor command can be changed with the CODE_FLOW_EDITOR environment variable."""
    text = str(path)
    if re.search(r'["%&|^<>]', text):
        raise ToolError("INVALID_ARGUMENTS", "路徑含有無法安全傳給外部程式的字元。")
    if how == "explorer":
        if os.name == "nt":
            subprocess.Popen(f'explorer /select,"{text}"')
        elif sys.platform == "darwin":
            subprocess.Popen(["open", "-R", text])
        else:
            subprocess.Popen(["xdg-open", str(Path(text).parent)])
        return {"opened": text, "with": "explorer"}
    if how not in (None, "", "code"):
        raise ToolError("INVALID_ARGUMENTS", "with 只能是 code 或 explorer。")
    editor = find_editor()
    if not editor:
        raise ToolError("EDITOR_NOT_FOUND", "找不到 VS Code 的 code 指令（安裝時勾選加入 PATH，或設定 CODE_FLOW_EDITOR）。")
    try:
        subprocess.Popen([editor, "-g", f"{text}:{line}"])
    except OSError as e:
        raise ToolError("EDITOR_FAILED", f"無法啟動編輯器 {editor}：{e}（可設定 CODE_FLOW_EDITOR 指向 code.cmd 或 Code.exe）。")
    return {"opened": text, "line": line, "with": "code", "editor": editor}


def find_editor():
    """The editor command. On Windows VS Code's bin folder holds both `code` (a shell script for Git Bash /
    WSL, which Windows cannot start) and `code.cmd`; some Python versions' shutil.which("code") returns the
    script, so look for code.cmd / code.exe first."""
    configured = os.environ.get("CODE_FLOW_EDITOR")
    if configured:
        return shutil.which(configured) or configured
    names = ("code.cmd", "code.exe", "code") if os.name == "nt" else ("code",)
    for name in names:
        found = shutil.which(name)
        if found and (os.name != "nt" or os.path.splitext(found)[1].lower() in (".cmd", ".exe", ".bat")):
            return found
    return None


class LocalServer(ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"
    daemon_threads = True

    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "CodeFlow"
    timeout = 15

    def log_message(self, format, *args):
        pass

    def handle(self):
        try:
            super().handle()
        except ConnectionError:
            pass

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        ancestors = " ".join(("'self'", *self.server.hub_origins))
        theme_sources = " ".join(f"{origin}/tool-theme.css" for origin in self.server.hub_origins)
        self.send_header("Content-Security-Policy",
                         f"default-src 'self'; style-src 'self' {CYTOSCAPE_STYLE} {theme_sources}; img-src 'self' data: blob:; "
                         f"base-uri 'none'; form-action 'none'; frame-ancestors {ancestors}")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def send_bytes(self, status, content_type, content):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)

    def send_json(self, status, value):
        self.send_bytes(status, "application/json; charset=utf-8",
                        json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8"))

    def validate_host(self):
        hosts = self.headers.get_all("Host", [])
        port = self.server.server_port
        if len(hosts) != 1 or hosts[0].lower() not in (f"localhost:{port}", f"127.0.0.1:{port}"):
            raise HttpError(403, "FORBIDDEN_HOST", "Host 必須是此伺服器的 loopback 位址。")

    def read_body(self):
        lengths = self.headers.get_all("Content-Length", [])
        size = int(lengths[0]) if len(lengths) == 1 and re.fullmatch(r"[0-9]{1,10}", lengths[0]) else None
        raw = self.rfile.read(size) if size is not None and size <= MAX_BODY else b""
        if self.headers.get_all("X-Toolbox-Request") != ["1"]:
            raise HttpError(403, "MISSING_TOOLBOX_HEADER", "缺少 X-Toolbox-Request: 1。")
        origins = self.headers.get_all("Origin", [])
        allowed = (*loopback_origins(self.server.server_port), *self.server.hub_origins)
        if origins and (len(origins) != 1 or origins[0].lower() not in allowed):
            raise HttpError(403, "FORBIDDEN_ORIGIN", "不允許此請求來源。")
        types = self.headers.get_all("Content-Type", [])
        if len(types) != 1 or types[0].partition(";")[0].strip().lower() != "application/json":
            raise HttpError(415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type 必須是 application/json。")
        if size is None:
            raise HttpError(400, "INVALID_BODY_LENGTH", "需要有效的 Content-Length。")
        if size > MAX_BODY:
            self.close_connection = True
            raise HttpError(413, "PAYLOAD_TOO_LARGE", "請求內容上限為 24 MB。")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise HttpError(400, "BAD_JSON", "請提供有效的 UTF-8 JSON 物件。") from exc
        if not isinstance(value, dict):
            raise HttpError(400, "BAD_JSON", "請求本體必須是 JSON 物件。")
        return value

    def handle_request(self):
        try:
            self.validate_host()
            method = "GET" if self.command == "HEAD" else self.command
            if method not in ("GET", "POST"):
                raise HttpError(405, "METHOD_NOT_ALLOWED", "不支援此 HTTP 方法。")
            body = self.read_body() if method == "POST" else {}
            path, _, raw_query = self.path.partition("?")
            if method == "GET" and path in STATIC_FILES:
                name, content_type = STATIC_FILES[path]
                self.send_bytes(200, f"{content_type}; charset=utf-8", (ROOT / "ui" / name).read_bytes())
                return
            if method == "GET" and path == "/favicon.ico":
                self.send_bytes(204, "image/x-icon", b"")
                return
            status, result = self.server.api.route(method, path, parse_qs(raw_query, keep_blank_values=True), body)
            self.send_json(status, result)
        except HttpError as exc:
            self.send_json(exc.status, exc.response)
        except ToolError as exc:
            status = (404 if exc.code.endswith("NOT_FOUND") or exc.code == "NOT_INDEXED"
                      else 409 if exc.code in ("JOB_BUSY", "CONFIRM_REQUIRED") else 400)
            self.send_json(status, {"ok": False, "error": {"code": exc.code, "message": str(exc),
                                                           "detail": exc.detail}})
        except (ConnectionError, TimeoutError):
            self.close_connection = True
        except Exception as exc:
            self.close_connection = True
            print(f"Web request failed: {exc}", file=sys.stderr)
            self.send_json(500, HttpError(500, "INTERNAL", "伺服器處理請求時發生錯誤。").response)

    do_GET = do_HEAD = do_POST = do_DELETE = do_OPTIONS = do_PUT = do_PATCH = handle_request


def parent_alive(pid):
    return pid_alive(pid)


def watch_parent(server, pid):
    while parent_alive(pid):
        time.sleep(1)
    server.shutdown()


def bind_server(port, default):
    candidates = [port] if port is not None else [*range(default, default + 21), 0]
    for candidate in candidates:
        try:
            return LocalServer(("127.0.0.1", candidate), Handler)
        except OSError as exc:
            if port is None and candidate != 0:
                continue
            code = getattr(exc, "winerror", None) or exc.errno
            if code in (10048, errno.EADDRINUSE):
                reason = "port 已被其他程式佔用"
            elif code in (10013, errno.EACCES):
                reason = "port 被 Windows 保留或拒絕存取"
            else:
                reason = str(exc)
            raise ToolError("BIND_FAILED", f"無法監聽 127.0.0.1:{candidate}，{reason}", 5) from exc


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int)
    parser.add_argument("--open-browser", action="store_true")
    parser.add_argument("--parent-pid", type=int, default=0)
    parser.add_argument("--data-dir")
    parser.add_argument("--hub-origin")
    args = parser.parse_args(argv)
    hub_port = 8700
    if args.hub_origin:
        match = re.fullmatch(r"http://(?:127\.0\.0\.1|localhost):([0-9]{1,5})", args.hub_origin, re.I)
        if not match:
            parser.error("--hub-origin must be an HTTP loopback origin with a port")
        hub_port = int(match[1])
    try:
        data = data_dir(args.data_dir)
        manifest = read_json(ROOT / "tool.json")
        for file, _ in set(STATIC_FILES.values()):
            if not (ROOT / "ui" / file).is_file():
                raise ToolError("ASSET_MISSING", f"缺少介面檔案 {file}。", 1)
        server = bind_server(args.port, manifest["web"]["defaultPort"])
    except (ToolError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return getattr(exc, "exit_code", 1)
    with server:
        server.managed = bool(args.parent_pid)
        server.hub_origins = loopback_origins(hub_port)
        server.api = Api(data, manifest, server)
        url = f"http://127.0.0.1:{server.server_port}"
        print(f"READY {url}", flush=True)
        if args.parent_pid:
            threading.Thread(target=watch_parent, args=(server, args.parent_pid), daemon=True).start()
        if args.open_browser:
            threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
