"""Localhost-safe threaded HTTP web-admin & API login deception honeypot."""
from __future__ import annotations

import datetime
import json
import pathlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from src.core.classifier import HttpProbeEvent, classify_http_probe

FAKE_LOGIN_HTML = """<!doctype html>
<html><head><title>Admin Portal Sign In</title></head>
<body><h1>Administration Console</h1>
<form method="POST" action="/admin/login">
<input name="username" type="text"/><input name="password" type="password"/>
<button type="submit">Sign In</button></form></body></html>"""


class HttpDecoyServer:
    """Isolated HTTP deception server capturing GET/POST probes against common admin & secret paths."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8088, log_path: str | pathlib.Path | None = None) -> None:
        self.host = host
        self.port = port
        self.log_path = pathlib.Path(log_path) if log_path else None
        self.captured_events: list[HttpProbeEvent] = []
        self._lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _record(self, ev: HttpProbeEvent) -> None:
        with self._lock:
            self.captured_events.append(ev)
            if self.log_path is not None:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(ev.to_jsonl() + "\n")

    def start_background(self) -> int:
        parent = self

        class DecoyHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _capture(self, method: str) -> None:
                parts = urlsplit(self.path)
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(min(length, 2048)).decode("utf-8", errors="replace") if length > 0 else ""
                ua = self.headers.get("User-Agent", "")
                tags, sev, score = classify_http_probe(parts.path, parts.query, raw_body, ua)
                ev = HttpProbeEvent(
                    timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    source_ip=str(self.client_address[0]),
                    method=method,
                    path=parts.path,
                    query=parts.query,
                    user_agent=ua,
                    body_preview=raw_body[:120],
                    tags=tags,
                    severity=sev,
                    risk_score=score,
                )
                parent._record(ev)

                if parts.path.startswith("/api/"):
                    payload = json.dumps({"error": "invalid_credentials", "code": "AUTH_401"}).encode("utf-8")
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Server", "nginx/1.24.0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(payload)
                elif parts.path == "/.env":
                    body = b"APP_ENV=decoy_sandbox\nCANARY_TRAP_ID=HTTP-ENV-001\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    status = 401 if method == "POST" else 200
                    self.send_response(status)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Server", "Apache/2.4.58")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(FAKE_LOGIN_HTML.encode("utf-8"))

            def do_GET(self) -> None:  # noqa: N802
                self._capture("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._capture("POST")

        self._httpd = ThreadingHTTPServer((self.host, self.port), DecoyHandler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
