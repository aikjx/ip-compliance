"""Single-user loopback dashboard. Project content is rendered as text."""

import json
import secrets
import socket
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .licenses import Context
from .report import csv_text, html_text, json_text
from .rules import parse_markets
from .scanner import scan

WEB_DIR = Path(__file__).resolve().with_name("webui")
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/ui.css": ("ui.css", "text/css; charset=utf-8"),
    "/ui.js": ("ui.js", "application/javascript; charset=utf-8"),
}
DOWNLOADS = {
    "/api/report.json": ("report.json", "application/json; charset=utf-8", json_text, "utf-8"),
    "/api/report.html": ("report.html", "text/html; charset=utf-8", html_text, "utf-8"),
    "/api/findings.csv": ("findings.csv", "text/csv; charset=utf-8", csv_text, "utf-8-sig"),
}


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port=0, allowed_root=None):
        self.root = Path(allowed_root).resolve(strict=True) if allowed_root else None
        if self.root is not None and not self.root.is_dir():
            raise ValueError("工作台的扫描范围必须是目录")
        self.token = secrets.token_urlsafe(32)
        self.active = threading.Lock()
        self.last = None
        self.static = {route: ((WEB_DIR / name).read_text(encoding="utf-8"), content_type)
                       for route, (name, content_type) in STATIC.items()}
        super().__init__(("127.0.0.1", port), Handler)
        self.host = f"127.0.0.1:{self.server_port}"
        self.url = "http://" + self.host


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, *_):
        pass

    def packet(self, status, payload, mime, filename=None):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            pass

    def json(self, status, payload):
        self.packet(status, json.dumps(payload, ensure_ascii=True).encode("ascii"), "application/json; charset=utf-8")

    def trusted_host(self):
        if self.headers.get("Host") != self.server.host:
            self.json(403, {"error": "请使用工作台启动时显示的本地地址。"})
            return False
        return True

    def authorized(self, post=False):
        if not self.trusted_host():
            return False
        token = self.headers.get("X-IPGuard-Token", "")
        if not token.isascii() or not secrets.compare_digest(token, self.server.token) or (
                post and self.headers.get("Origin") != self.server.url):
            self.json(403, {"error": "工作台会话无效，请刷新页面。"})
            return False
        return True

    def do_GET(self):
        if not self.trusted_host():
            return
        if self.path in self.server.static:
            body, mime = self.server.static[self.path]
            if self.path == "/":
                body = body.replace("__LOCAL_TOKEN__", self.server.token)
            self.packet(200, body.encode("utf-8"), mime)
        elif self.path in DOWNLOADS:
            if not self.authorized():
                return
            latest = self.server.last
            if latest is None or self.headers.get("X-IPGuard-Run", "") != latest[0]:
                self.json(409, {"error": "运行结果已更新，请重新扫描后导出。"})
                return
            name, mime, render, encoding = DOWNLOADS[self.path]
            self.packet(200, render(latest[1]).encode(encoding), mime, name)
        else:
            self.json(404, {"error": "此页面不存在。"})

    def do_POST(self):
        if self.path != "/api/scan":
            self.json(404, {"error": "此页面不存在。"})
            return
        if not self.authorized(post=True):
            return
        if not self.server.active.acquire(blocking=False):
            self.json(409, {"error": "已有扫描在运行，请稍后再试。"})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= 16000 or self.headers.get_content_type() != "application/json":
                raise ValueError("请求格式无效")
            args = json.loads(self.rfile.read(size))
            if not isinstance(args, dict) or not isinstance(args.get("project"), str) or not args["project"].strip():
                raise ValueError("请填写项目目录")
            scenario = args.get("scenario", "distribution")
            if scenario not in {"distribution", "saas", "internal"}:
                raise ValueError("请选择发行场景")
            if not isinstance(args.get("markets"), str) or type(args.get("commercial")) is not bool or type(args.get("modified")) is not bool:
                raise ValueError("核对市场和用途选项")
            project = Path(args["project"]).expanduser().resolve(strict=True)
            if self.server.root is not None:
                project.relative_to(self.server.root)
            def local_path(raw):
                if not isinstance(raw, str) or not raw.strip():
                    raise ValueError("输入证据路径无效")
                path = Path(raw).expanduser()
                # Preserve the last path segment so the loader can reject file links.
                path = path.parent.resolve(strict=True) / path.name
                if self.server.root is not None:
                    path.resolve(strict=True).relative_to(self.server.root)
                return path

            requested = args.get("sbom", [])
            if not isinstance(requested, list) or len(requested) > 20:
                raise ValueError("最多可导入 20 个清单")
            bom = tuple(local_path(raw) for raw in requested)
            reference = local_path(args["reference"]) if args.get("reference") else None
            approvals = local_path(args["approvals"]) if args.get("approvals") else None
            context = Context(scenario, args["commercial"], parse_markets(args["markets"]), args["modified"])
            project_id = args.get("project_id", "")
            if not isinstance(project_id, str):
                raise ValueError("项目标识类型无效")
            report = scan(project, context, sboms=bom, reference=reference, approvals=approvals, project_id=project_id,
                          standards_profile=args.get("standards_profile", "standard"))
            run_id = secrets.token_hex(16)
            self.server.last = (run_id, report)
            self.json(200, {"run": run_id, "report": report})
        except (OSError, ValueError, TypeError, AttributeError, LookupError, RecursionError):
            self.json(400, {"error": "无法扫描。请核对本地目录、市场和导入证据格式。"})
        finally:
            self.server.active.release()


def serve_local(port=0, root=None, launch=False):
    with LocalServer(port, root) as server:
        print(server.url, flush=True)
        if launch:
            threading.Thread(target=webbrowser.open, args=(server.url,), daemon=True).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
