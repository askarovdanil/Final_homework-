"""Local HTTP imitation of the VirusTotal IP report endpoint.

All responses are synthetic. The server listens only on 127.0.0.1 and
exists only while the demonstration is running.
"""

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterator
from urllib.parse import unquote, urlsplit


@contextmanager
def demo_api(fixture_path: Path) -> Iterator[str]:
    """Start a temporary local server and yield its API base URL."""
    with fixture_path.open(encoding="utf-8-sig") as handle:
        fixture = json.load(handle)
    if not isinstance(fixture, dict):
        raise ValueError("Учебный файл API должен содержать JSON-объект")
    responses = fixture.get("responses")
    if not isinstance(responses, dict):
        raise ValueError("В учебном файле API отсутствует объект responses")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            prefix = "/api/v3/ip_addresses/"
            path = urlsplit(self.path).path
            ip = unquote(path[len(prefix):]) if path.startswith(prefix) else ""
            if ip in responses:
                self.send_json(200, responses[ip])
            else:
                self.send_json(404, {
                    "error": {"code": "NotFoundError", "message": "Demo IP not found"}
                })

        def send_json(self, status, payload):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Demo-Data", "true")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                # The client may have reached its read timeout already.
                return

        def log_message(self, format_string, *args):
            # Keep the console focused on detections; never print headers.
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield "http://127.0.0.1:{}/api/v3".format(server.server_port)
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)
