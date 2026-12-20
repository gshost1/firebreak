"""Loopback-only HTTP server for the Firebreak board (stdlib only).

Hardening: binds 127.0.0.1 only, Host allow-list (DNS rebinding), Origin and
Sec-Fetch-Site checks (cross-site requests), JSON-only POST bodies with a
size cap, no CORS headers, fixed static file map (no path traversal), and
generic error messages.
"""

from __future__ import annotations

import json
import re
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Optional

from .board import Board, BoardFull, ValidationError, report_markdown
from .demo import DemoError, DemoRunner

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MAX_BODY = 64 * 1024
STATIC_DIR = Path(__file__).resolve().parent / "static"
HTML = "text/html; charset=utf-8"
JS = "text/javascript; charset=utf-8"
CSS = "text/css; charset=utf-8"
# Fixed map: request path -> (file names tried in order, content type).
STATIC_FILES = {
    "/": (("repair.html", "index.html"), HTML),   # board index until repair.html exists
    "/index.html": (("index.html",), HTML),
    "/app.js": (("app.js",), JS),
    "/style.css": (("style.css",), CSS),
    "/ui.css": (("ui.css",), CSS),          # shared app shell for all three pages
    "/repair.js": (("repair.js",), JS),
    "/repair.css": (("repair.css",), CSS),
    "/benchmarks.html": (("benchmarks.html",), HTML),
    "/benchmarks.js": (("benchmarks.js",), JS),
    "/benchmarks.css": (("benchmarks.css",), CSS),
    "/benchmark.json": (("benchmark.json",), "application/json; charset=utf-8"),
}
REPORT_RE = re.compile(r"^/api/jobs/([0-9a-f]{32})/report$")
DEMO_RE = re.compile(r"^/api/demo/([0-9a-f]{32})(?:/(proof|patch))?$")
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
        "frame-ancestors 'none'"
    ),
}


class FirebreakServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, port: int, board: Board, static_dir: Path = STATIC_DIR,
                 quiet: bool = False, demo: Optional[DemoRunner] = None) -> None:
        self.board = board
        self.demo = demo or DemoRunner()
        self.static_dir = static_dir
        self.quiet = quiet
        super().__init__((HOST, port), Handler)

    @property
    def port(self) -> int:
        return self.server_address[1]

    def allowed_hosts(self) -> set:
        return {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}

    def allowed_origins(self) -> set:
        return {f"http://{h}" for h in self.allowed_hosts()}


class Handler(BaseHTTPRequestHandler):
    server: FirebreakServer
    server_version = "Firebreak"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 15  # seconds per socket read; limits slow-client thread pinning

    # -- plumbing --------------------------------------------------------
    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        if not self.server.quiet:
            sys.stderr.write("firebreak: %s - %s\n" % (self.address_string(), format % args))

    def _send(self, status: int, body: bytes, content_type: str,
              extra: Optional[dict] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload, extra: Optional[dict] = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", extra)

    def _error(self, status: int, message: str, extra: Optional[dict] = None) -> None:
        self._json(status, {"error": message}, extra)

    def send_error(self, code, message=None, explain=None):
        # Replace the stdlib HTML error page with a JSON body.
        self.close_connection = True
        try:
            text = message or HTTPStatus(code).phrase
        except ValueError:
            text = "error"
        self._error(code, text, {"Connection": "close"})

    def _guard(self) -> bool:
        """Reject DNS-rebinding and cross-site requests. True when allowed."""
        host = (self.headers.get("Host") or "").strip().lower()
        if host not in self.server.allowed_hosts():
            self._error(HTTPStatus.FORBIDDEN, "host not allowed")
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin.strip().lower() not in self.server.allowed_origins():
            self._error(HTTPStatus.FORBIDDEN, "origin not allowed")
            return False
        site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if site and site not in ("same-origin", "none"):
            self._error(HTTPStatus.FORBIDDEN, "cross-site request not allowed")
            return False
        return True

    def _dispatch(self, method: str) -> None:
        try:
            if not self._guard():
                return
            path = self.path.split("?", 1)[0].split("#", 1)[0]
            if method in ("GET", "HEAD"):
                self._get(path)
            elif method == "POST":
                self._post(path)
            else:
                self._error(HTTPStatus.METHOD_NOT_ALLOWED, "method not allowed",
                            {"Allow": "GET, HEAD, POST"})
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            self.close_connection = True
            try:
                self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "internal error")
            except Exception:
                pass

    def do_GET(self):
        self._dispatch("GET")

    def do_HEAD(self):
        self._dispatch("HEAD")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def do_PATCH(self):
        self._dispatch("PATCH")

    def do_OPTIONS(self):
        self._dispatch("OPTIONS")

    # -- routes ----------------------------------------------------------
    def _get(self, path: str) -> None:
        if path == "/api/board":
            self._json(HTTPStatus.OK, self.server.board.snapshot())
            return
        match = REPORT_RE.match(path)
        if match:
            self._report(match.group(1))
            return
        if path == "/api/demo":
            self._json(HTTPStatus.OK, self.server.demo.state())
            return
        match = DEMO_RE.match(path)
        if match:
            self._demo_get(match.group(1), match.group(2))
            return
        if path in STATIC_FILES:
            self._static(*STATIC_FILES[path])
            return
        self._error(HTTPStatus.NOT_FOUND, "not found")

    def _post(self, path: str) -> None:
        if path == "/api/demo":
            self._demo_post()
            return
        if path != "/api/jobs":
            if (path == "/api/board" or REPORT_RE.match(path) or DEMO_RE.match(path)
                    or path in STATIC_FILES):
                self._error(HTTPStatus.METHOD_NOT_ALLOWED, "method not allowed",
                            {"Allow": "GET, HEAD"})
            else:
                self._error(HTTPStatus.NOT_FOUND, "not found")
            return
        payload = self._read_json()
        if payload is _INVALID:
            return
        try:
            job = self.server.board.submit(payload)
        except ValidationError as exc:
            self._error(HTTPStatus.BAD_REQUEST, str(exc))
            return
        except BoardFull as exc:
            self._error(HTTPStatus.TOO_MANY_REQUESTS, str(exc), {"Retry-After": "5"})
            return
        self._json(HTTPStatus.CREATED, job, {"Location": f"/api/jobs/{job['id']}"})

    def _read_json(self):
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            self.close_connection = True
            self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "content type must be application/json")
            return _INVALID
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            self._error(HTTPStatus.LENGTH_REQUIRED, "chunked bodies are not supported")
            return _INVALID
        raw_length = self.headers.get("Content-Length")
        if raw_length is None or not raw_length.strip().isdigit():
            self.close_connection = True
            self._error(HTTPStatus.LENGTH_REQUIRED, "content length required")
            return _INVALID
        length = int(raw_length.strip())
        if length > MAX_BODY:
            self.close_connection = True
            if length <= 16 * MAX_BODY:  # drain modest overruns so the client sees the 413
                self.rfile.read(length)
            self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request body too large")
            return _INVALID
        body = self.rfile.read(length)
        if len(body) != length:
            self.close_connection = True
            self._error(HTTPStatus.BAD_REQUEST, "incomplete request body")
            return _INVALID
        try:
            return json.loads(body.decode("utf-8"), parse_constant=_reject_constant,
                              object_pairs_hook=_no_duplicates)
        except (UnicodeDecodeError, ValueError, RecursionError):
            self._error(HTTPStatus.BAD_REQUEST, "request body must be valid JSON")
            return _INVALID

    def _report(self, job_id: str) -> None:
        job = self.server.board.get(job_id)
        if job is None:
            self._error(HTTPStatus.NOT_FOUND, "job not found")
            return
        if job["status"] != "done":
            self._error(HTTPStatus.CONFLICT, f"report not available (status: {job['status']})")
            return
        body = report_markdown(job).encode("utf-8")
        self._send(HTTPStatus.OK, body, "text/markdown; charset=utf-8", {
            "Content-Disposition": f'attachment; filename="firebreak-{job_id}.md"',
        })

    def _demo_post(self) -> None:
        payload = self._read_json()
        if payload is _INVALID:
            return
        try:
            run = self.server.demo.start(payload)
        except DemoError as exc:
            self._error(exc.code, str(exc))
            return
        self._json(HTTPStatus.ACCEPTED, run, {"Location": f"/api/demo/{run['id']}"})

    def _demo_get(self, run_id: str, kind: Optional[str]) -> None:
        demo = self.server.demo
        if kind is None:
            run = demo.get(run_id)
            if run is None:
                self._error(HTTPStatus.NOT_FOUND, "run not found")
            else:
                self._json(HTTPStatus.OK, run)
            return
        found, body = demo.proof(run_id) if kind == "proof" else demo.patch(run_id)
        if not found:
            self._error(HTTPStatus.NOT_FOUND, "run not found")
            return
        if body is None:
            self._error(HTTPStatus.CONFLICT, f"{kind} not available for this run")
            return
        if kind == "proof":
            ctype, name = "application/json; charset=utf-8", f"firebreak-demo-{run_id}-proof.json"
        else:
            ctype, name = "text/x-diff; charset=utf-8", f"firebreak-demo-{run_id}.patch"
        self._send(HTTPStatus.OK, body, ctype,
                   {"Content-Disposition": f'attachment; filename="{name}"'})

    def _static(self, names: tuple, content_type: str) -> None:
        for name in names:
            try:
                body = (self.server.static_dir / name).read_bytes()
            except OSError:
                continue
            self._send(HTTPStatus.OK, body, content_type)
            return
        self._error(HTTPStatus.NOT_FOUND, "not found")


_INVALID = object()


def _reject_constant(name):
    raise ValueError(f"invalid JSON constant {name}")


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def make_server(port: int = DEFAULT_PORT, board: Optional[Board] = None,
                static_dir: Path = STATIC_DIR, quiet: bool = False,
                demo: Optional[DemoRunner] = None) -> FirebreakServer:
    return FirebreakServer(port, board or Board(), static_dir=static_dir, quiet=quiet,
                           demo=demo)


def serve(port: int = DEFAULT_PORT, board: Optional[Board] = None,
          on_ready: Optional[Callable[[FirebreakServer], None]] = None) -> None:
    """Bind, run ``on_ready`` (after a successful bind only), then serve.

    Binding failures raise OSError before ``on_ready`` runs, so callers can
    defer billed work until the board is known to be reachable.
    """
    httpd = make_server(port, board=board)
    if on_ready is not None:
        try:
            on_ready(httpd)
        except BaseException:
            httpd.server_close()
            httpd.board.shutdown()
            httpd.demo.shutdown()
            raise
    print(f"Firebreak board on http://{HOST}:{httpd.port}/ (Ctrl-C to stop)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        httpd.board.shutdown()
        httpd.demo.shutdown()
