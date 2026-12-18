"""Локальная HTTP-модель получения отчета VirusTotal по IP.
Ответы синтетические. Сервер слушает только 127.0.0.1 и работает
в течение демонстрационного сбора данных"""

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterator
from urllib.parse import unquote, urlsplit


@contextmanager
def demo_api(fixture_path: Path) -> Iterator[str]:
    """Запустить временный сервер и гарантированно закрыть его"""
    with fixture_path.open(encoding="utf-8-sig") as handle:
        fixture = json.load(handle)
    if not isinstance(fixture, dict):
        raise ValueError("Учебный файл API должен содержать JSON-объект")
    responses = fixture.get("responses")
    if not isinstance(responses, dict):
        raise ValueError("В учебном файле API отсутствует объект responses")

    class Handler(BaseHTTPRequestHandler):
        """Вернуть подготовленный JSON для учебных IP-адресов"""

        def do_GET(self):
            """Обработать запрос API без выхода к внешнему сервису"""

            prefix = "/api/v3/ip_addresses/"
            path = urlsplit(self.path).path
            ip = (
                unquote(path[len(prefix):]) if path.startswith(prefix) else ""
            )
            if ip in responses:
                self.send_json(200, responses[ip])
            else:
                self.send_json(
                    404,
                    {
                        "error": {
                            "code": "NotFoundError",
                            "message": "Demo IP not found",
                        }
                    },
                )

        def send_json(self, status, payload):
            """Записать JSON-ответ в UTF-8 с явной длиной тела"""

            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Demo-Data", "true")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                # Клиент мог закрыть соединение после истечения таймаута
                return

        def log_message(self, format_string, *args):
            """Подавить вспомогательный HTTP-журнал в консоли."""

            return

    # Порт 0 позволяет ОС выбрать свободный локальный порт
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    # Отдельный поток обслуживает HTTP во время анализа данных
    worker.start()
    try:
        yield "http://127.0.0.1:{}/api/v3".format(server.server_port)
    finally:
        # Контекстный менеджер освобождает сокет и после ошибок анализа
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)
