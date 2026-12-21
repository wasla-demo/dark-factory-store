"""Unit tests for the scheme-restricted HTTP helper in .gates/gates.py."""

from __future__ import annotations

import http.server
import importlib.util
import sys
import threading
from pathlib import Path

import pytest


def _load_gates_module():
    path = Path(__file__).resolve().parent.parent / ".gates" / "gates.py"
    spec = importlib.util.spec_from_file_location("df_gates_http", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_http_request_rejects_file_and_non_http_schemes() -> None:
    gates = _load_gates_module()
    with pytest.raises(ValueError, match="Unsupported or invalid URL scheme"):
        gates._http_request("file:///etc/passwd")
    with pytest.raises(ValueError, match="Unsupported or invalid URL scheme"):
        gates._http_request("ftp://example.com/resource")
    with pytest.raises(ValueError, match="Unsupported or invalid URL scheme"):
        gates._http_request("http:///missing-host")


def test_http_request_fetches_local_http_endpoint() -> None:
    gates = _load_gates_module()

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, body = gates._http_request(f"http://127.0.0.1:{port}/health", timeout=2)
        assert status == 200
        assert body == b'{"status":"ok"}'
    finally:
        server.shutdown()
        server.server_close()
